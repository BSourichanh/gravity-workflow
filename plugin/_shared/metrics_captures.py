"""Read-only bounded capture & history reader for Gravity Metrics (Python 3.10+ stdlib)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from typing import Any, Optional, Union

from .path_safety import is_symlink_or_junction, safe_home_dir

GRAVITY_METRICS_HOME_ENV = "GRAVITY_METRICS_HOME"
GRAVITY_HOME_ENV = "GRAVITY_HOME"
DEFAULT_MAX_CAPTURES_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_HISTORY_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_HISTORY_LINE_BYTES = 512 * 1024
UTF8_BOM = b"\xef\xbb\xbf"


def _expand_user_path(raw: Union[str, os.PathLike[str]]) -> str:
    text = os.fspath(raw).strip()
    if not text:
        return ""
    if text == "~" or text.startswith(("~/", "~\\")):
        try:
            home = os.fspath(safe_home_dir())
        except RuntimeError:
            return os.path.expanduser(text)
        return home if text == "~" else os.path.join(home, text[2:].lstrip("/\\"))
    return os.path.expanduser(text)


def _abs_no_resolve(path: Union[str, os.PathLike[str]]) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _has_symlink_segment(paths: tuple[Path, ...]) -> bool:
    return any(is_symlink_or_junction(p) for p in paths)


def resolve_metrics_home_ro(
    gemini_home: Optional[Union[str, os.PathLike[str]]] = None,
    metrics_home: Optional[Union[str, os.PathLike[str]]] = None,
) -> Optional[Path]:
    """Resolve the Gravity Metrics store directory in strict read-only mode.

    When `metrics_home` or `gemini_home` is explicitly provided, host
    `GRAVITY_METRICS_HOME` and `GRAVITY_HOME` environment overrides are ignored.
    Returns `None` if any resolved segment is a symlink/junction or unavailable.
    """
    if metrics_home is not None:
        expanded = _expand_user_path(metrics_home)
        if not expanded:
            return None
        store = _abs_no_resolve(expanded)
        return None if is_symlink_or_junction(store) else store

    if gemini_home is not None:
        expanded = _expand_user_path(gemini_home)
        if not expanded:
            return None
        g_home = _abs_no_resolve(expanded)
        gravity_dir = g_home / "gravity"
        store = gravity_dir / "metrics"
        return None if _has_symlink_segment((g_home, gravity_dir, store)) else store

    env_mh = os.environ.get(GRAVITY_METRICS_HOME_ENV, "").strip()
    if env_mh:
        store = _abs_no_resolve(_expand_user_path(env_mh))
        return None if is_symlink_or_junction(store) else store

    env_gh = os.environ.get(GRAVITY_HOME_ENV, "").strip()
    if env_gh:
        base = _abs_no_resolve(_expand_user_path(env_gh))
        store = base / "metrics"
        return None if _has_symlink_segment((base, store)) else store

    try:
        g_home = _abs_no_resolve(safe_home_dir() / ".gemini")
    except RuntimeError:
        return None
    gravity_dir = g_home / "gravity"
    store = gravity_dir / "metrics"
    return None if _has_symlink_segment((g_home, gravity_dir, store)) else store


def _resolve_store_dir(
    metrics_home: Optional[Union[str, os.PathLike[str]]] = None,
    gemini_home: Optional[Union[str, os.PathLike[str]]] = None,
) -> Optional[Path]:
    store_dir = resolve_metrics_home_ro(gemini_home=gemini_home, metrics_home=metrics_home)
    if store_dir is None or is_symlink_or_junction(store_dir) or not store_dir.is_dir():
        return None
    return store_dir


def read_active_captures_ro(
    metrics_home: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    gemini_home: Optional[Union[str, os.PathLike[str]]] = None,
    max_bytes: int = DEFAULT_MAX_CAPTURES_BYTES,
) -> dict[str, dict[str, Any]]:
    """Read active_captures.json safely with symlink rejection and bounded file size."""
    if max_bytes <= 0:
        return {}
    store_dir = _resolve_store_dir(metrics_home=metrics_home, gemini_home=gemini_home)
    if store_dir is None:
        return {}

    cap_path = store_dir / "active_captures.json"
    if is_symlink_or_junction(cap_path):
        return {}
    try:
        st = cap_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return {}
        if st.st_size <= 0 or st.st_size > max_bytes:
            return {}
        with open(cap_path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return {}

    if len(raw) > max_bytes:
        return {}
    if raw.startswith(UTF8_BOM):
        raw = raw[len(UTF8_BOM) :]
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {}

    if not isinstance(parsed, dict):
        return {}
    captures = parsed.get("captures")
    if not isinstance(captures, dict):
        return {}
    return {
        cid.strip(): dict(entry)
        for cid, entry in captures.items()
        if isinstance(cid, str) and cid.strip() and isinstance(entry, dict)
    }


def _scan_history_file_for_sealed_cid(
    hist_path: Path,
    cid_clean: str,
    *,
    max_bytes: int,
    max_line_bytes: int = DEFAULT_MAX_HISTORY_LINE_BYTES,
) -> bool:
    if max_bytes <= 0 or max_line_bytes <= 0 or is_symlink_or_junction(hist_path):
        return False
    try:
        st = hist_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            return False
        bytes_read = 0
        with open(hist_path, "rb") as fh:
            while bytes_read < max_bytes:
                remaining = max_bytes - bytes_read
                cap = min(max_line_bytes, remaining) + 1
                raw_line = fh.readline(cap)
                if not raw_line:
                    break
                is_first_line = bytes_read == 0
                bytes_read += len(raw_line)
                if bytes_read > max_bytes:
                    break
                if len(raw_line) > max_line_bytes and not raw_line.endswith(b"\n"):
                    # Drain oversized line in bounded chunks without buffering it in memory.
                    while bytes_read < max_bytes:
                        drain = fh.readline(min(max_line_bytes, max_bytes - bytes_read))
                        if not drain:
                            break
                        bytes_read += len(drain)
                        if drain.endswith(b"\n"):
                            break
                    continue
                if is_first_line and raw_line.startswith(UTF8_BOM):
                    raw_line = raw_line[len(UTF8_BOM) :]
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except ValueError:
                    continue
                if (
                    isinstance(obj, dict)
                    and obj.get("conversation_id") == cid_clean
                    and str(obj.get("status") or "archived").strip().lower() == "archived"
                ):
                    return True
    except OSError:
        return False
    return False


def is_cid_sealed_ro(
    cid: str,
    metrics_home: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    gemini_home: Optional[Union[str, os.PathLike[str]]] = None,
    max_history_bytes: int = DEFAULT_MAX_HISTORY_BYTES,
) -> bool:
    """Return True when `cid` appears as archived in data/history.jsonl or history.jsonl."""
    cid_clean = cid.strip() if isinstance(cid, str) else ""
    if not cid_clean or max_history_bytes <= 0:
        return False
    store_dir = _resolve_store_dir(metrics_home=metrics_home, gemini_home=gemini_home)
    if store_dir is None:
        return False

    data_dir = store_dir / "data"
    candidates: list[Path] = []
    if not is_symlink_or_junction(data_dir):
        candidates.append(data_dir / "history.jsonl")
    candidates.append(store_dir / "history.jsonl")

    for hist_path in candidates:
        if _scan_history_file_for_sealed_cid(hist_path, cid_clean, max_bytes=max_history_bytes):
            return True
    return False


def is_cid_captured_or_sealed_ro(
    cid: str,
    metrics_home: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    gemini_home: Optional[Union[str, os.PathLike[str]]] = None,
    max_captures_bytes: int = DEFAULT_MAX_CAPTURES_BYTES,
    max_history_bytes: int = DEFAULT_MAX_HISTORY_BYTES,
) -> bool:
    """Return True when `cid` is currently captured or sealed in Gravity Metrics."""
    cid_clean = cid.strip() if isinstance(cid, str) else ""
    if not cid_clean:
        return False
    store_dir = _resolve_store_dir(metrics_home=metrics_home, gemini_home=gemini_home)
    if store_dir is None:
        return False

    captures = read_active_captures_ro(metrics_home=store_dir, max_bytes=max_captures_bytes)
    if cid_clean in captures:
        return True
    return is_cid_sealed_ro(cid_clean, metrics_home=store_dir, max_history_bytes=max_history_bytes)
