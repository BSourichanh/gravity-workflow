#!/usr/bin/env python3
"""Génération déterministe de Context Pack AST (0 token LLM) pour les builders Swarm."""

import ast
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

DEFAULT_MAX_PACK_BYTES = 24_000
CHANGELOG_HEAD_LINES = 40

_ANCHOR_RE = re.compile(
    r"`\s*([A-Za-z0-9_./\-]+?)(?:::([A-Za-z0-9_.]+))?(?:\s*\((?:~L|L)?(\d+)(?:-(?:~L|L)?(\d+))?\))?\s*`"
)


def _resolve_plugin_root() -> Path:
    here = Path(__file__).resolve().parent.parent
    if (here / "observability").is_dir() and (here / "workflows").is_dir():
        return here
    cwd_plugin = Path.cwd().resolve() / "plugin"
    return cwd_plugin if (cwd_plugin / "observability").is_dir() else here


PLUGIN_ROOT = _resolve_plugin_root()
for _sub in (PLUGIN_ROOT, PLUGIN_ROOT / "observability", PLUGIN_ROOT / "workflows"):
    _sub_dir = _sub.resolve()
    if _sub_dir.is_dir() and str(_sub_dir) not in sys.path:
        sys.path.insert(0, str(_sub_dir))

from _shared.atomic_io import write_text_atomic  # type: ignore[import-not-found]  # noqa: E402


def _merge_ranges(ranges: Iterable[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Fusionne les plages de lignes qui se chevauchent ou sont contiguës."""
    valid = sorted(r for r in ranges if r[0] <= r[1])
    if not valid:
        return []
    merged = [valid[0]]
    for cur_s, cur_e in valid[1:]:
        last_s, last_e = merged[-1]
        if cur_s <= last_e + 1:
            merged[-1] = (last_s, max(last_e, cur_e))
        else:
            merged.append((cur_s, cur_e))
    return merged


def parse_task_anchors(markdown_text: str) -> Dict[str, Dict[str, Any]]:
    """Parse les ancres ::symbole et (~L<start>[-L<end>]) depuis le markdown de la tâche."""
    text = str(markdown_text or "")
    sec = re.search(r"##\s+Ancres exactes.*?(?=\n##|\Z)", text, re.DOTALL | re.IGNORECASE)
    search_text = sec.group(0) if sec else text

    anchors: Dict[str, Dict[str, Any]] = {}
    for line in search_text.splitlines():
        line_s = line.strip()
        if not line_s.startswith(("-", "*")):
            continue
        for m in _ANCHOR_RE.finditer(line_s):
            fpath = m.group(1).strip()
            sym = m.group(2)
            s_str, e_str = m.group(3), m.group(4)
            if fpath not in anchors:
                anchors[fpath] = {"symbols": [], "line_ranges": []}
            if sym and sym not in anchors[fpath]["symbols"]:
                anchors[fpath]["symbols"].append(sym)
            if s_str is not None:
                s = int(s_str)
                e = int(e_str) if e_str is not None else s
                anchors[fpath]["line_ranges"].append((s, e))

    for fpath, data in anchors.items():
        if fpath == "CHANGELOG.md" or fpath.endswith("/CHANGELOG.md"):
            if not data["line_ranges"]:
                data["line_ranges"].append((1, CHANGELOG_HEAD_LINES))
    return anchors


def extract_text_slices(content: str, line_ranges: Sequence[Tuple[int, int]]) -> str:
    """Extrait des plages de lignes numérotées L<n>: avec séparateur ... entre plages."""
    lines = content.splitlines()
    merged = _merge_ranges(line_ranges)
    chunks: List[str] = []
    for start, end in merged:
        s = max(1, start)
        e = min(len(lines), end)
        if s > e:
            continue
        chunk = "\n".join(f"L{i}: {lines[i - 1]}" for i in range(s, e + 1))
        if chunk:
            chunks.append(chunk)
    return "\n...\n".join(chunks)


def extract_python_slices(
    source: str,
    symbols: Sequence[str] = (),
    line_ranges: Sequence[Tuple[int, int]] = (),
) -> str:
    """Extrait imports et symboles ciblés via AST, avec repli ~L si SyntaxError."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return extract_text_slices(source, line_ranges) if line_ranges else ""

    ranges: List[Tuple[int, int]] = []
    # 1. Imports top-level
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))

    # 2. Symboles ciblés
    sym_set = set(symbols)
    if sym_set:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name in sym_set:
                    ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))
                if isinstance(node, ast.ClassDef):
                    for child in node.body:
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            if child.name in sym_set or f"{node.name}.{child.name}" in sym_set:
                                ranges.append((child.lineno, getattr(child, "end_lineno", child.lineno)))
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in sym_set:
                        ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id in sym_set:
                    ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))

    # 3. Plages explicites
    ranges.extend(line_ranges)
    merged = _merge_ranges(ranges)
    if not merged:
        return ""
    return extract_text_slices(source, merged)


def build_context_pack(
    plan_text_or_path: Union[str, Path],
    worktree_path: Union[str, Path],
    output_path: Optional[Union[str, Path]] = None,
    max_bytes: int = DEFAULT_MAX_PACK_BYTES,
) -> Optional[Path]:
    """Adapteur I/O: génère un Context Pack borné, anti-traversal et anti-symlink (retourne None si 0 ancre)."""
    if isinstance(plan_text_or_path, Path):
        if not plan_text_or_path.is_file():
            return None
        raw_text = plan_text_or_path.read_text(encoding="utf-8", errors="replace")
    else:
        text_cand = str(plan_text_or_path).strip()
        p = Path(text_cand)
        if "\n" not in text_cand and p.is_file():
            raw_text = p.read_text(encoding="utf-8", errors="replace")
        else:
            raw_text = text_cand

    wt = Path(worktree_path).resolve()
    if not wt.is_dir():
        return None

    anchors = parse_task_anchors(raw_text)
    if not anchors:
        return None

    sections: List[str] = []
    for rel_str, spec in anchors.items():
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            continue
        cand = (wt / rel).resolve()
        try:
            cand.relative_to(wt)
        except ValueError:
            continue
        if (wt / rel).is_symlink() or cand.is_symlink() or not cand.is_file():
            continue

        try:
            file_content = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if cand.suffix == ".py":
            slices = extract_python_slices(file_content, spec["symbols"], spec["line_ranges"])
            lang = "python"
        else:
            ranges = spec["line_ranges"]
            if not ranges and cand.name == "CHANGELOG.md":
                ranges = [(1, CHANGELOG_HEAD_LINES)]
            slices = extract_text_slices(file_content, ranges) if ranges else ""
            lang = "markdown" if cand.suffix == ".md" else "text"

        if slices.strip():
            sections.append(f"## `{rel_str}`\n```{lang}\n{slices}\n```")

    if not sections:
        return None

    header = "# Context Pack (0 token LLM)\n\n"
    body = "\n\n".join(sections) + "\n"
    full_content = header + body

    raw_bytes = full_content.encode("utf-8")
    if len(raw_bytes) > max_bytes:
        trunc_marker = f"\n[... tronqué à {max_bytes} octets ...]\n"
        budget = max_bytes - len(trunc_marker.encode("utf-8"))
        if budget > 0:
            truncated = raw_bytes[:budget].decode("utf-8", errors="ignore")
            full_content = truncated + trunc_marker
        else:
            full_content = raw_bytes[:max_bytes].decode("utf-8", errors="ignore")

    if output_path:
        dest = Path(output_path).resolve()
    else:
        dest = wt / ".context_pack.md"

    dest.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(dest, full_content)
    return dest
