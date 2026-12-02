"""Read-only optional metadata reader for Diaulos ($AGENT_BRIDGE_HOME / ~/.agent-bridge), Python 3.10+ stdlib."""

from __future__ import annotations

import json
import os
from pathlib import Path
import time
from typing import Any, Optional, Union

from .path_safety import is_symlink_or_junction, safe_home_dir

AGENT_BRIDGE_HOME_ENV = "AGENT_BRIDGE_HOME"
MAX_DIAULOS_FILES = 200
MAX_PEER_FILE_BYTES = 65_536
PEER_STALE_SECONDS = 6 * 3600
PEER_BEAT_MISSES = 3

_KNOWN_KINDS: tuple[str, ...] = ("claude", "agy", "vibe", "remote", "ext")


def empty_diaulos_state() -> dict[str, Any]:
    """Return a clean empty Diaulos state payload."""
    return {"available": False, "peers": [], "inbox_pending": {}}


def _expand_user_path(raw: Union[str, os.PathLike[str]]) -> str:
    text = os.fspath(raw).strip()
    if not text:
        return ""
    if text == "~" or text.startswith(("~/", "~\\")):
        try:
            home = os.fspath(safe_home_dir())
        except RuntimeError:
            return os.path.expanduser(text)
        return home if text == "~" else os.path.join(home, text[2:])
    return os.path.expanduser(text)


def resolve_agent_bridge_home(
    bridge_home: Optional[Union[str, os.PathLike[str]]] = None,
) -> Optional[Path]:
    """Resolve $AGENT_BRIDGE_HOME or default ~/.agent-bridge without creating directories."""
    if bridge_home is not None:
        expanded = _expand_user_path(bridge_home)
        return Path(expanded) if expanded else None
    env_val = os.environ.get(AGENT_BRIDGE_HOME_ENV, "").strip()
    if env_val:
        return Path(_expand_user_path(env_val))
    try:
        return safe_home_dir() / ".agent-bridge"
    except RuntimeError:
        return None


def classify_peer_kind(address: str) -> str:
    """Classify a Diaulos address into one of claude|agy|vibe|remote|ext."""
    addr = address.strip()
    if addr.startswith("remote:"):
        return "remote"
    for prefix in ("claude", "agy", "vibe", "ext"):
        if addr == prefix or addr.startswith(prefix + ":"):
            return prefix
    return "ext"


def _fs_name(address: str) -> str:
    return address.replace(":", "-")


def normalize_inbox_address(
    dir_name: str,
    known_name_map: Optional[dict[str, str]] = None,
) -> str:
    """Convert an inbox directory name (e.g. agy-123) back to its Diaulos address."""
    cleaned = dir_name.strip()
    if not cleaned:
        return ""
    if known_name_map and cleaned in known_name_map:
        return known_name_map[cleaned]
    if ":" in cleaned:
        return cleaned
    for prefix in _KNOWN_KINDS:
        dash_prefix = prefix + "-"
        if cleaned.startswith(dash_prefix) and len(cleaned) > len(dash_prefix):
            return f"{prefix}:{cleaned[len(dash_prefix):]}"
    return cleaned


def _coerce_float(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    val = float(value)
    return val if val == val else None  # reject NaN


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import _winapi  # type: ignore[import-not-found]
            handle = _winapi.OpenProcess(0x1000, False, int(pid))
        except OSError as exc:
            return getattr(exc, "winerror", None) == 5
        try:
            return _winapi.GetExitCodeProcess(handle) == 259
        except OSError:
            return False
        finally:
            _winapi.CloseHandle(handle)
    if os.path.isdir("/proc"):
        return os.path.exists(f"/proc/{pid}")
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_peer_live(raw: dict[str, Any], *, now: float) -> bool:
    if raw.get("gone") is True and not raw.get("cli"):
        return False
    if isinstance(raw.get("live"), bool):
        return raw["live"]

    beat = _coerce_float(raw.get("beat"))
    last_seen = _coerce_float(raw.get("last_seen"))
    if beat is not None and beat > 0.0:
        if last_seen is None or (now - last_seen) > (PEER_BEAT_MISSES * beat):
            return False

    pids: list[int] = []
    for key in ("relay_pid", "pid", "agy_pid", "runner_pid"):
        val = raw.get(key)
        if not isinstance(val, bool) and isinstance(val, int) and val > 0:
            pids.append(val)
    if pids:
        return any(_is_pid_alive(pid) for pid in pids)

    for ts_key in ("last_seen", "modified", "loaded_at"):
        ts = _coerce_float(raw.get(ts_key))
        if ts is not None:
            return (now - ts) < PEER_STALE_SECONDS

    return raw.get("gone") is False


def _read_peer_metadata(
    file_path: str,
    stem: str,
    *,
    now: float,
) -> Optional[dict[str, Any]]:
    if is_symlink_or_junction(file_path):
        return None
    try:
        st = os.stat(file_path)
    except OSError:
        return None
    if not os.path.isfile(file_path) or st.st_size <= 0 or st.st_size > MAX_PEER_FILE_BYTES:
        return None
    try:
        with open(file_path, "r", encoding="utf-8") as fh:
            parsed = json.load(fh)
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None

    raw_addr = parsed.get("address")
    if isinstance(raw_addr, str) and raw_addr.strip():
        address = raw_addr.strip()
    elif isinstance(parsed.get("conversation"), str) and parsed["conversation"].strip():
        address = f"agy:{parsed['conversation'].strip()}"
    else:
        address = normalize_inbox_address(stem)
    if not address:
        return None

    raw_ws = parsed.get("workspace")
    workspace = raw_ws.strip() if isinstance(raw_ws, str) else ""

    return {
        "address": address,
        "kind": classify_peer_kind(address),
        "workspace": workspace,
        "live": _is_peer_live(parsed, now=now),
        "pending_count": 0,
    }


def _scan_peers_dir(
    peers_dir: str,
    budget: int,
    *,
    now: float,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], int]:
    peers_by_addr: dict[str, dict[str, Any]] = {}
    name_map: dict[str, str] = {}
    files_seen = 0

    if budget <= 0 or is_symlink_or_junction(peers_dir) or not os.path.isdir(peers_dir):
        return peers_by_addr, name_map, files_seen
    try:
        entries = sorted(os.listdir(peers_dir))
    except OSError:
        return peers_by_addr, name_map, files_seen

    for name in entries:
        if files_seen >= budget:
            break
        if name.startswith(".") or not name.endswith(".json"):
            continue
        fpath = os.path.join(peers_dir, name)
        if is_symlink_or_junction(fpath) or not os.path.isfile(fpath):
            continue
        files_seen += 1
        meta = _read_peer_metadata(fpath, name[:-5], now=now)
        if meta is None:
            continue
        addr = meta["address"]
        name_map[_fs_name(addr)] = addr
        existing = peers_by_addr.get(addr)
        if existing is None or (meta["live"] and not existing["live"]):
            peers_by_addr[addr] = meta

    return peers_by_addr, name_map, files_seen


def _scan_inbox_dir(
    inbox_dir: str,
    budget: int,
    known_name_map: dict[str, str],
) -> dict[str, int]:
    inbox_pending: dict[str, int] = {}
    if budget <= 0 or is_symlink_or_junction(inbox_dir) or not os.path.isdir(inbox_dir):
        return inbox_pending
    try:
        subdirs = sorted(os.listdir(inbox_dir))
    except OSError:
        return inbox_pending

    files_seen = 0
    subdirs_seen = 0
    for sub_name in subdirs:
        if files_seen >= budget or subdirs_seen >= budget:
            break
        if sub_name.startswith("."):
            continue
        sub_path = os.path.join(inbox_dir, sub_name)
        if is_symlink_or_junction(sub_path) or not os.path.isdir(sub_path):
            continue
        subdirs_seen += 1
        try:
            msg_entries = sorted(os.listdir(sub_path))
        except OSError:
            continue
        count = 0
        for msg_name in msg_entries:
            if files_seen >= budget:
                break
            if msg_name.startswith(".") or not msg_name.endswith(".json"):
                continue
            msg_path = os.path.join(sub_path, msg_name)
            if is_symlink_or_junction(msg_path) or not os.path.isfile(msg_path):
                continue
            files_seen += 1
            count += 1
        if count > 0:
            addr = normalize_inbox_address(sub_name, known_name_map)
            if addr:
                inbox_pending[addr] = inbox_pending.get(addr, 0) + count

    return inbox_pending


def read_diaulos_state(
    bridge_home: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    max_files: int = MAX_DIAULOS_FILES,
) -> dict[str, Any]:
    """Read structural Diaulos peer & inbox counts strictly read-only, bounded to <= 200 files.

    Never reads inbox message bodies or secrets. Returns available=False silently when absent.
    """
    home_path = resolve_agent_bridge_home(bridge_home)
    if home_path is None:
        return empty_diaulos_state()

    home_str = os.path.abspath(os.fspath(home_path))
    if is_symlink_or_junction(home_str) or not os.path.isdir(home_str):
        return empty_diaulos_state()

    try:
        with os.scandir(home_str):
            pass
    except OSError:
        return empty_diaulos_state()

    limit = max(0, min(int(max_files), MAX_DIAULOS_FILES))
    now = time.time()

    peers_by_addr, name_map, peer_files_seen = _scan_peers_dir(
        os.path.join(home_str, "peers"),
        limit,
        now=now,
    )
    remaining_budget = max(0, limit - peer_files_seen)
    inbox_pending = _scan_inbox_dir(
        os.path.join(home_str, "inbox"),
        remaining_budget,
        name_map,
    )

    peers: list[dict[str, Any]] = []
    for addr in sorted(peers_by_addr):
        entry = peers_by_addr[addr]
        entry["pending_count"] = inbox_pending.get(addr, 0)
        peers.append(entry)

    return {
        "available": True,
        "peers": peers,
        "inbox_pending": {addr: inbox_pending[addr] for addr in sorted(inbox_pending)},
    }


__all__ = [
    "AGENT_BRIDGE_HOME_ENV",
    "MAX_DIAULOS_FILES",
    "MAX_PEER_FILE_BYTES",
    "PEER_BEAT_MISSES",
    "PEER_STALE_SECONDS",
    "classify_peer_kind",
    "empty_diaulos_state",
    "normalize_inbox_address",
    "read_diaulos_state",
    "resolve_agent_bridge_home",
]
