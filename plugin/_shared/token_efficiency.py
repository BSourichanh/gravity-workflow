"""Pure stdlib token efficiency, compaction, cache-spike, and error accumulator (0 I/O)."""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from .transcript_reader import extract_shell_nonzero_code, normalize_user_prompt, strip_file_uri

META_TOOLS: frozenset[str] = frozenset({
    "exit_plan_mode", "enter_plan_mode", "manage_task", "schedule", "update_steps", "update_focus",
})
MUTATION_TOOLS: frozenset[str] = frozenset({
    "edit_file", "write_file", "replace_file_content", "multi_replace_file_content", "write_to_file",
})
IMAGE_READ_TOOLS: frozenset[str] = frozenset({"read_file", "view_file"})
IMAGE_EXTENSIONS: tuple[str, ...] = (".png", ".jpg", ".jpeg", ".webp")
_PATH_ARG_KEYS: tuple[str, ...] = (
    "Path", "path", "AbsolutePath", "TargetFile", "file_path", "target_file", "file", "File", "FilePath", "uri", "URI",
)

CACHE_SPIKE_THRESHOLD = 30_000
CONTEXT_HIGH_THRESHOLD = 250_000
MAX_CONTEXT_SERIES_POINTS = 24

_SYSTEM_MSG_BLOCK_RE = re.compile(r"<SYSTEM_MESSAGE>.*?(?:</SYSTEM_MESSAGE>|$)", re.DOTALL | re.IGNORECASE)
_COMPACT_SLASH_RE = re.compile(r"(?:^|\s)/compact(?::[a-z0-9_-]+)?(?=$|\s)", re.IGNORECASE)
_API_503_RE = re.compile(r"\b(?:503|429)\b|UNAVAILABLE", re.IGNORECASE)
_HOOK_DENIAL_RE = re.compile(r"pre-tool\s+hook|denied\s+by", re.IGNORECASE)
_ERROR_STATUSES: frozenset[str] = frozenset({"ERROR", "INVALID", "FAILED"})


def _safe_nonneg_int(val: Any) -> int:
    if val is None or isinstance(val, bool):
        return 0
    if isinstance(val, (int, float)):
        return max(0, int(val))
    if isinstance(val, str) and val.strip():
        try:
            return max(0, int(val.strip()))
        except ValueError:
            try:
                return max(0, int(float(val.strip())))
            except ValueError:
                return 0
    return 0


def _first_present_int(dicts: tuple[dict[str, Any], ...], keys: tuple[str, ...]) -> int:
    for d in dicts:
        for key in keys:
            if d.get(key) is not None:
                return _safe_nonneg_int(d[key])
    return 0


def _first_nonempty_str(dicts: tuple[dict[str, Any], ...], keys: tuple[str, ...]) -> str:
    for d in dicts:
        for key in keys:
            val = d.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _extract_user_prompt_text(obj: dict[str, Any]) -> str:
    for key in ("content", "text", "prompt"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val
    ui = obj.get("userInput")
    if isinstance(ui, dict):
        for key in ("userResponse", "text", "content", "prompt"):
            val = ui.get(key)
            if isinstance(val, str) and val.strip():
                return val
        if isinstance(ui.get("items"), list):
            parts = [str(it.get("text") or "") for it in ui["items"] if isinstance(it, dict) and it.get("text")]
            if parts:
                return "\n".join(parts)
    return ""


def _has_manual_compact(prompt_text: str) -> bool:
    if not prompt_text:
        return False
    cleaned = normalize_user_prompt(_SYSTEM_MSG_BLOCK_RE.sub(" ", prompt_text))
    return bool(_COMPACT_SLASH_RE.search(cleaned))


def _is_manual_compact_checkpoint(recent_steps: list[tuple[str, str]]) -> bool:
    if recent_steps and recent_steps[-1][0] == "USER_INPUT" and _has_manual_compact(recent_steps[-1][1]):
        return True
    if len(recent_steps) >= 2 and recent_steps[-2][0] == "USER_INPUT" and recent_steps[-1][0] == "SYSTEM_MESSAGE":
        return _has_manual_compact(recent_steps[-2][1])
    return False


def _parse_tool_args(tc: dict[str, Any]) -> dict[str, Any]:
    fn = tc.get("function")
    for raw in (tc.get("args"), tc.get("arguments"), tc.get("argumentsJson"), tc.get("input"), fn.get("arguments") if isinstance(fn, dict) else None):
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str) and raw.strip():
            try:
                parsed = json.loads(raw)
            except ValueError:
                continue
            if isinstance(parsed, dict):
                return parsed
    return {}


def _extract_tool_name(tc: dict[str, Any]) -> str:
    raw = tc.get("name") or tc.get("toolName") or (tc["function"].get("name") if isinstance(tc.get("function"), dict) else None)
    return raw.strip().lower() if isinstance(raw, str) and raw.strip() else ""


def _is_image_read(tool_name: str, args: dict[str, Any]) -> bool:
    if tool_name not in IMAGE_READ_TOOLS or not args:
        return False
    for key in _PATH_ARG_KEYS:
        raw_val = args.get(key)
        if isinstance(raw_val, str) and raw_val.strip():
            return strip_file_uri(raw_val).lower().endswith(IMAGE_EXTENSIONS)
    return False


def _extract_planner_fields(obj: dict[str, Any]) -> tuple[int, int, int, str, list[dict[str, Any]]]:
    pr = obj.get("plannerResponse") if isinstance(obj.get("plannerResponse"), dict) else {}
    pr_meta = pr.get("metadata") if isinstance(pr.get("metadata"), dict) else {}
    top_meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    usage_dicts = tuple(
        d for d in (pr_meta.get("usage"), pr.get("usage"), top_meta.get("usage"), obj.get("usage"), pr_meta, pr, top_meta, obj)
        if isinstance(d, dict)
    )
    in_tok = _first_present_int(usage_dicts, ("input_tokens", "inputTokens", "prompt_tokens", "promptTokens"))
    out_tok = _first_present_int(usage_dicts, ("output_tokens", "outputTokens", "completion_tokens", "completionTokens"))
    cache_tok = _first_present_int(
        usage_dicts, ("cache_read_tokens", "cacheReadTokens", "cache_read_input_tokens", "cached_content_token_count", "cachedContentTokenCount"),
    )
    model = _first_nonempty_str((obj, pr, pr_meta, top_meta, *usage_dicts), ("model", "modelName", "model_name"))
    raw_tcs = next((src[k] for src in (obj, pr) for k in ("tool_calls", "toolCalls") if isinstance(src.get(k), list)), ())
    return in_tok, out_tok, cache_tok, model, [tc for tc in raw_tcs if isinstance(tc, dict)]


def _extract_error_text(obj: dict[str, Any]) -> str:
    parts: list[str] = []
    stack: list[Any] = [obj.get(k) for k in ("content", "message", "error", "errorMessage", "detail", "reason", "metadata") if k in obj]
    while stack:
        val = stack.pop()
        if isinstance(val, str) and val.strip():
            parts.append(val)
        elif isinstance(val, dict):
            for k in ("statusDetail", "content", "error", "reason", "details", "detail", "errorMessage", "userErrorMessage", "message"):
                if k in val:
                    stack.append(val[k])
    return "\n".join(parts)


def _downsample_series(samples: list[int], max_points: int = MAX_CONTEXT_SERIES_POINTS) -> list[int]:
    n = len(samples)
    if n <= max_points or max_points <= 1:
        return list(samples[:max_points] if max_points > 0 else ())
    return [int(samples[(i * (n - 1)) // (max_points - 1)]) for i in range(max_points)]


def new_efficiency_acc() -> dict[str, Any]:
    """Create a fresh single-stream accumulator for token efficiency metrics."""
    return {
        "recent_steps": [], "after_checkpoint": False, "auto_compact_count": 0, "manual_compact_count": 0,
        "productive_new_tokens": 0, "meta_new_tokens": 0, "text_only_new_tokens": 0, "mutation_count": 0,
        "image_reads_root_count": 0, "prev_model": "", "model_switch_count": 0, "model_switch_uncached_tokens": 0,
        "cache_spike_count": 0, "cache_spike_uncached_tokens": 0, "context_turns": 0, "context_sum": 0,
        "turns_over_250k_count": 0, "max_context_tokens": 0, "last_context_tokens": 0, "context_samples": [],
        "error_breakdown": {"api_503": 0, "hook_denial": 0, "tool_error": 0},
    }


def _record_error(acc: dict[str, Any], obj: dict[str, Any], step_type: str, status_up: str) -> None:
    breakdown = acc["error_breakdown"]
    if step_type == "ERROR_MESSAGE" or status_up in _ERROR_STATUSES:
        err_text = _extract_error_text(obj)
        if step_type == "ERROR_MESSAGE" and _API_503_RE.search(err_text):
            breakdown["api_503"] += 1
        elif _HOOK_DENIAL_RE.search(err_text):
            breakdown["hook_denial"] += 1
        else:
            breakdown["tool_error"] += 1
        return
    if step_type == "GENERIC" and extract_shell_nonzero_code(obj.get("content")) is not None:
        breakdown["tool_error"] += 1
        return
    exit_code = obj.get("exit_code") if obj.get("exit_code") is not None else obj.get("exitCode")
    if isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0:
        breakdown["tool_error"] += 1


def update_efficiency_acc(acc: dict[str, Any], obj: dict[str, Any]) -> None:
    """Update token efficiency accumulator from one parsed transcript step dict."""
    if not isinstance(obj, dict):
        return
    step_type = str(obj.get("type") or obj.get("step_type") or obj.get("stepType") or "").strip().upper()
    _record_error(acc, obj, step_type, str(obj.get("status") or "").strip().upper())

    if step_type == "CHECKPOINT":
        acc["manual_compact_count" if _is_manual_compact_checkpoint(acc["recent_steps"]) else "auto_compact_count"] += 1
        acc["after_checkpoint"] = True
    elif step_type == "PLANNER_RESPONSE":
        in_tok, out_tok, cache_tok, model, tool_calls = _extract_planner_fields(obj)
        new_tok = in_tok + out_tok
        tool_names: list[str] = []
        for tc in tool_calls:
            if not (tname := _extract_tool_name(tc)):
                continue
            tool_names.append(tname)
            if tname in MUTATION_TOOLS:
                acc["mutation_count"] += 1
            if _is_image_read(tname, _parse_tool_args(tc)):
                acc["image_reads_root_count"] += 1

        bucket = "text_only_new_tokens" if not tool_names else ("meta_new_tokens" if all(t in META_TOOLS for t in tool_names) else "productive_new_tokens")
        acc[bucket] += new_tok

        prev_model = acc["prev_model"]
        if model and prev_model and model != prev_model:
            acc["model_switch_count"] += 1
            acc["model_switch_uncached_tokens"] += in_tok
        elif in_tok > CACHE_SPIKE_THRESHOLD and not acc["after_checkpoint"]:
            acc["cache_spike_count"] += 1
            acc["cache_spike_uncached_tokens"] += in_tok
        if model:
            acc["prev_model"] = model
        acc["after_checkpoint"] = False

        ctx = in_tok + cache_tok
        if ctx > 0:
            acc["context_turns"] += 1
            acc["context_sum"] += ctx
            if ctx >= CONTEXT_HIGH_THRESHOLD:
                acc["turns_over_250k_count"] += 1
            acc["max_context_tokens"] = max(acc["max_context_tokens"], ctx)
            acc["last_context_tokens"] = ctx
            acc["context_samples"].append(ctx)

    prompt_text = _extract_user_prompt_text(obj) if step_type == "USER_INPUT" else ""
    recent = acc["recent_steps"]
    recent.append((step_type, prompt_text))
    if len(recent) > 2:
        del recent[:-2]


def finalize_efficiency(
    acc: dict[str, Any], *, root_useful_tokens: Optional[int] = None, total_useful_tokens: Optional[int] = None,
) -> dict[str, Any]:
    """Compute final deterministic token efficiency metrics from an accumulator."""
    auto_c, manual_c = int(acc.get("auto_compact_count") or 0), int(acc.get("manual_compact_count") or 0)
    prod, meta, text_only = int(acc.get("productive_new_tokens") or 0), int(acc.get("meta_new_tokens") or 0), int(acc.get("text_only_new_tokens") or 0)
    total_new = prod + meta + text_only
    mutations = int(acc.get("mutation_count") or 0)
    ctx_turns, ctx_sum = int(acc.get("context_turns") or 0), int(acc.get("context_sum") or 0)
    over_250k = int(acc.get("turns_over_250k_count") or 0)
    err = acc.get("error_breakdown") or {}

    root_share: Optional[float] = None
    if (
        root_useful_tokens is not None and total_useful_tokens is not None
        and not isinstance(root_useful_tokens, bool) and not isinstance(total_useful_tokens, bool)
        and total_useful_tokens > 0 and root_useful_tokens >= 0
    ):
        root_share = round(100.0 * root_useful_tokens / total_useful_tokens, 1)

    return {
        "auto_compact_count": auto_c, "manual_compact_count": manual_c, "compaction_count": auto_c + manual_c,
        "productive_new_tokens": prod, "meta_new_tokens": meta, "text_only_new_tokens": text_only, "total_new_tokens": total_new,
        "efficiency_pct": round(100.0 * prod / total_new, 1) if total_new > 0 else 0.0,
        "mutation_count": mutations, "new_tokens_per_mutation": round(total_new / mutations) if mutations > 0 else None,
        "image_reads_root_count": int(acc.get("image_reads_root_count") or 0),
        "model_switch_count": int(acc.get("model_switch_count") or 0),
        "model_switch_uncached_tokens": int(acc.get("model_switch_uncached_tokens") or 0),
        "cache_spike_count": int(acc.get("cache_spike_count") or 0),
        "cache_spike_uncached_tokens": int(acc.get("cache_spike_uncached_tokens") or 0),
        "turns_over_250k_count": over_250k,
        "turns_over_250k_pct": round(100.0 * over_250k / ctx_turns, 1) if ctx_turns > 0 else 0.0,
        "avg_context_tokens": round(ctx_sum / ctx_turns) if ctx_turns > 0 else 0,
        "max_context_tokens": int(acc.get("max_context_tokens") or 0),
        "last_context_tokens": int(acc.get("last_context_tokens") or 0),
        "context_series": _downsample_series(list(acc.get("context_samples") or [])),
        "error_breakdown": {"api_503": int(err.get("api_503") or 0), "hook_denial": int(err.get("hook_denial") or 0), "tool_error": int(err.get("tool_error") or 0)},
        "root_token_share_pct": root_share,
    }


__all__ = [
    "CACHE_SPIKE_THRESHOLD", "CONTEXT_HIGH_THRESHOLD", "IMAGE_EXTENSIONS", "IMAGE_READ_TOOLS",
    "MAX_CONTEXT_SERIES_POINTS", "META_TOOLS", "MUTATION_TOOLS",
    "finalize_efficiency", "new_efficiency_acc", "update_efficiency_acc",
]
