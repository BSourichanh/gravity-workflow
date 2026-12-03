#!/usr/bin/env python3
"""Package modulaire `policy` pour la politique de sécurité PreToolUse (100 % stdlib)."""

from .evaluator import evaluate_tool_call, inspect_workflow_code
from .paths import is_harness_protected, matches_any, normalize_path

_LAZY_EXPORTS = {
    "inspect_inline_python_code": ".python_ast",
    "extract_command_head_and_args": ".shell_parser",
    "split_shell_segments": ".shell_parser",
}


def __getattr__(name: str):
    mod_name = _LAZY_EXPORTS.get(name)
    if mod_name is not None:
        import importlib

        mod = importlib.import_module(mod_name, __name__)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "evaluate_tool_call",
    "extract_command_head_and_args",
    "inspect_inline_python_code",
    "inspect_workflow_code",
    "is_harness_protected",
    "matches_any",
    "normalize_path",
    "split_shell_segments",
]
