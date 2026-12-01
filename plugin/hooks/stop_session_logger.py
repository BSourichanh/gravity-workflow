#!/usr/bin/env python3
"""Hook Stop Gravity Workflow : journalisation centralisée `runs.jsonl` + adaptation consultative `evo`."""

import datetime
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Optional

HOOKS_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = HOOKS_DIR.parent
OBS_DIR = PLUGIN_ROOT / "observability"
for _p in (str(PLUGIN_ROOT), str(OBS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_GRAVITY_CORE_ONLY_RE = re.compile(r"^/gravity(?::gravity)?(?:\s+(.*))?$", re.IGNORECASE | re.DOTALL)
_GRAVITY_CONSULTATIVE_SUBCMDS = frozenset({"status", "doctor", "dashboard", "modules", "help", "overview"})
_WORKFLOW_RELEVANT_CMD_RE = re.compile(
    r"^/(?:gravity-workflow(?::gravity-workflow)?|gravity-architect(?::gravity-architect)?|gravity-bridge(?::gravity-bridge)?|caveman(?::caveman)?)(?:\s|$)",
    re.IGNORECASE,
)


def _is_relevant_user_prompt(raw: Any, normalize_fn: Callable[[Optional[str]], str]) -> bool:
    """Return True when a USER_INPUT invokes a non-consultative Gravity command or /caveman."""
    txt = normalize_fn(raw if isinstance(raw, str) else str(raw or ""))
    if not txt:
        return False
    if _WORKFLOW_RELEVANT_CMD_RE.match(txt):
        return True
    if (m_core := _GRAVITY_CORE_ONLY_RE.match(txt)) is not None:
        rest = (m_core.group(1) or "").strip()
        if not rest or rest.split(None, 1)[0].strip().lower() in _GRAVITY_CONSULTATIVE_SUBCMDS:
            return False
        return True
    return False


def _resolve_existing_transcript(
    event: dict[str, Any],
    *,
    first_not_none_fn: Callable[..., Any],
    resolve_cid_fn: Callable[[Optional[dict[str, Any]]], Optional[str]],
    is_symlink_fn: Callable[[Any], bool],
    ensure_no_symlink_under_fn: Callable[[Any, Any], Path],
) -> Optional[Path]:
    """Return an existing safe transcript file from transcriptPath or ANTIGRAVITY_BRAIN_DIR, else None."""
    raw_tp = first_not_none_fn(event.get("transcriptPath"), event.get("transcript_path"))
    if isinstance(raw_tp, str) and raw_tp.strip():
        cand = Path(raw_tp.strip()).expanduser()
        if is_symlink_fn(cand) or cand.is_file():
            return cand
    env_brain = os.environ.get("ANTIGRAVITY_BRAIN_DIR", "").strip()
    cid = resolve_cid_fn(event)
    if env_brain and cid and "/" not in cid and "\\" not in cid and cid not in (".", ".."):
        brain_dir = Path(env_brain).expanduser()
        if brain_dir.is_dir() and not is_symlink_fn(brain_dir):
            cand = brain_dir / cid / ".system_generated" / "logs" / "transcript.jsonl"
            try:
                safe_cand = ensure_no_symlink_under_fn(brain_dir, cand)
            except (OSError, ValueError):
                return None
            if safe_cand.is_file():
                return safe_cand
    return None


def main() -> int:
    try:
        from _shared.hook_runtime import (  # type: ignore[import-not-found]
            configure_utf8_stdio,
            emit_ok,
            first_not_none,
            read_stdin_text,
            resolve_conversation_id,
            resolve_workspace_root,
        )
        from _shared.path_safety import (  # type: ignore[import-not-found]
            ensure_no_symlink_or_junction_under,
            is_symlink_or_junction,
        )
        from _shared.transcript_reader import (  # type: ignore[import-not-found]
            is_worktree_path,
            normalize_user_prompt,
            parse_transcript_steps,
        )
        from profile_engine import (  # type: ignore[import-not-found]
            evolve_on_stop,
            get_active_preset,
            role_models_from_preset,
        )
        from state_writer import append_run_log  # type: ignore[import-not-found]
    except Exception:
        sys.stdout.write("{}\n")
        sys.stdout.flush()
        return 0

    configure_utf8_stdio()
    try:
        raw_stdin = read_stdin_text()
        if not raw_stdin:
            emit_ok()
            return 0
        try:
            event = json.loads(raw_stdin)
        except Exception:
            emit_ok()
            return 0
        if not isinstance(event, dict):
            emit_ok()
            return 0
        ws_root = resolve_workspace_root(
            event,
            anchor_file=__file__,
            fallback_cwd=True,
            env_var="GRAVITY_WORKFLOW_WORKSPACE",
        )
        if ws_root is None:
            ws_root = Path.cwd()
        try:
            resolved_ws = str(ws_root.resolve())
        except OSError:
            resolved_ws = str(ws_root)
        if is_worktree_path(str(ws_root)) or is_worktree_path(resolved_ws):
            emit_ok()
            return 0

        transcript_file = _resolve_existing_transcript(
            event,
            first_not_none_fn=first_not_none,
            resolve_cid_fn=resolve_conversation_id,
            is_symlink_fn=is_symlink_or_junction,
            ensure_no_symlink_under_fn=ensure_no_symlink_or_junction_under,
        )
        if transcript_file is not None:
            has_relevant = any(
                obj.get("type") == "USER_INPUT" and _is_relevant_user_prompt(obj.get("content"), normalize_user_prompt)
                for obj in parse_transcript_steps(transcript_file)
            )
            if not has_relevant:
                emit_ok()
                return 0

        preset = get_active_preset(ws_root)
        entry = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "event": "Stop",
            "conversation_id": first_not_none(event.get("conversationId"), event.get("sessionId")),
            "model": event.get("modelName"),
            "preset_profile": str(preset.get("level") or "standard"),
            "role_models": role_models_from_preset(preset),
            "termination_reason": first_not_none(
                event.get("terminationReason"), event.get("stopReason")
            ),
            "execution_num": event.get("executionNum"),
            "fully_idle": event.get("fullyIdle"),
            "continuation_active": event.get("continuationActive"),
            "error": event.get("error"),
            "transcript_path": event.get("transcriptPath"),
            "cwd": str(ws_root),
        }

        append_run_log(ws_root, entry)
        evolve_on_stop(ws_root, entry)
    except Exception:
        pass
    emit_ok()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
