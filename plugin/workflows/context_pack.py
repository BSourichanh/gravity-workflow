#!/usr/bin/env python3
"""Génération déterministe de Context Pack AST (0 token LLM) pour les builders Swarm."""

import ast
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

DEFAULT_MAX_PACK_BYTES = 24_000
CHANGELOG_HEAD_LINES = 40
CONFIDENCE_EXTRACTED = "EXTRACTED"
CONFIDENCE_INFERRED = "INFERRED"
PACK_LEGEND = (
    "> Légende : [EXTRACTED] = AST statique résolu ; "
    "[INFERRED] = plage ~L, repli texte ou appel dynamique."
)
_DYNAMIC_BUILTIN_CALLS = frozenset({"getattr", "setattr", "delattr", "__import__", "eval", "exec"})

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./\-]+$")
_RANGES_GROUP_RE = re.compile(r"\s*(?:~?L?\d+(?:\s*-\s*~?L?\d+)?)(?:\s*,\s*(?:~?L?\d+(?:\s*-\s*~?L?\d+)?))*\s*")
_RANGE_ITEM_RE = re.compile(r"(?:~L|L)?(\d+)(?:\s*-\s*(?:~L|L)?(\d+))?")
_FILE_EXTENSIONS = frozenset(
    ".py .pyi .md .txt .json .jsonl .yaml .yml .toml .ini .cfg .sh .bash .ps1 "
    ".js .ts .jsx .tsx .html .css .sql .rst .patch .diff".split()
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
from _shared.path_safety import is_symlink_or_junction  # type: ignore[import-not-found]  # noqa: E402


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


def _looks_like_file_path(token: str) -> bool:
    if "/" in token or "\\" in token or token.lower() == "changelog.md":
        return True
    return Path(token).suffix.lower() in _FILE_EXTENSIONS


def _parse_line_ranges(ranges_raw: Optional[str]) -> List[Tuple[int, int]]:
    if not ranges_raw or not _RANGES_GROUP_RE.fullmatch(ranges_raw):
        return []
    out: List[Tuple[int, int]] = []
    for m in _RANGE_ITEM_RE.finditer(ranges_raw):
        s = int(m.group(1))
        e = int(m.group(2)) if m.group(2) is not None else s
        out.append((s, e))
    return out


def _add_anchor(anchors: Dict[str, Dict[str, Any]], fpath: str, sym: Optional[str], ranges: Sequence[Tuple[int, int]]) -> None:
    entry = anchors.setdefault(fpath, {"symbols": [], "line_ranges": []})
    if sym and sym not in entry["symbols"]:
        entry["symbols"].append(sym)
    entry["line_ranges"].extend(ranges)


def parse_task_anchors(markdown_text: str) -> Dict[str, Dict[str, Any]]:
    """Parse les ancres ::symbole et (~L<start>[-L<end>]) depuis le markdown de la tâche."""
    text = str(markdown_text or "").replace("\r\n", "\n")
    sec = re.search(r"^##\s+Ancres exactes\b.*?(?=\n##(?!#)\s|\Z)", text, re.DOTALL | re.IGNORECASE | re.MULTILINE)
    search_text = sec.group(0) if sec else text

    anchors: Dict[str, Dict[str, Any]] = {}
    for line in search_text.splitlines():
        line_s = line.strip()
        if not line_s.startswith(("-", "*")):
            continue
        head_part = re.split(r"\s+[—–]\s+|\s+--\s+|[—–]", line_s, maxsplit=1)[0]
        current_file: Optional[str] = None
        for bt in re.finditer(r"`([^`]+)`", head_part):
            for seg in re.split(r",\s*(?![^()]*\))", bt.group(1).strip()):
                m_seg = re.match(r"^(.+?)(?:\s*\(([^)]*)\))?\s*$", seg.strip()) if seg.strip() else None
                if not m_seg:
                    continue
                target_raw, ranges = m_seg.group(1).strip(), _parse_line_ranges(m_seg.group(2))
                if "::" in target_raw:
                    fpath_cand, sym_cand = (p.strip() for p in target_raw.split("::", 1))
                    if _TOKEN_RE.fullmatch(fpath_cand):
                        current_file = fpath_cand
                        sym = sym_cand if (sym_cand and _TOKEN_RE.fullmatch(sym_cand)) else None
                        _add_anchor(anchors, current_file, sym, ranges)
                elif _TOKEN_RE.fullmatch(target_raw):
                    if current_file is None or _looks_like_file_path(target_raw):
                        current_file = target_raw
                        _add_anchor(anchors, current_file, None, ranges)
                    else:
                        _add_anchor(anchors, current_file, target_raw, ranges)

    for fpath, data in anchors.items():
        if (fpath == "CHANGELOG.md" or fpath.endswith("/CHANGELOG.md")) and not data["line_ranges"]:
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


def _node_start_lineno(node: ast.AST) -> int:
    lineno = getattr(node, "lineno", 1)
    decs = getattr(node, "decorator_list", None) or ()
    return min([lineno, *(getattr(d, "lineno", lineno) for d in decs)]) if decs else lineno


def _collect_import_aliases(
    nodes: Iterable[ast.AST],
) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
    """Collecte les alias de modules/fonctions liés aux appels dynamiques."""
    dynamic_fns: Set[str] = set(_DYNAMIC_BUILTIN_CALLS)
    importlib_mods: Set[str] = {"importlib"}
    subprocess_mods: Set[str] = {"subprocess"}
    builtins_mods: Set[str] = {"builtins"}
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    if alias.name == "importlib":
                        importlib_mods.add(bound)
                    elif alias.name == "subprocess":
                        subprocess_mods.add(bound)
                    elif alias.name == "builtins":
                        builtins_mods.add(bound)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "importlib":
                    for alias in node.names:
                        if alias.name == "import_module":
                            dynamic_fns.add(alias.asname or alias.name)
                elif node.module == "subprocess":
                    for alias in node.names:
                        dynamic_fns.add(alias.asname or alias.name)
                elif node.module == "builtins":
                    for alias in node.names:
                        if alias.name in _DYNAMIC_BUILTIN_CALLS:
                            dynamic_fns.add(alias.asname or alias.name)
    return dynamic_fns, importlib_mods, subprocess_mods, builtins_mods


def _is_dynamic_call(
    call: ast.Call,
    dynamic_fns: Set[str],
    importlib_mods: Set[str],
    subprocess_mods: Set[str],
    builtins_mods: Set[str],
) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id in dynamic_fns
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        mod = func.value.id
        if mod in subprocess_mods:
            return True
        if mod in importlib_mods and func.attr == "import_module":
            return True
        if mod in builtins_mods and func.attr in _DYNAMIC_BUILTIN_CALLS:
            return True
    return False


def _nodes_have_dynamic_call(
    tree: ast.Module,
    extracted_nodes: Sequence[ast.AST],
    line_ranges: Sequence[Tuple[int, int]],
) -> bool:
    """Détecte les appels dynamiques suspects dans les nœuds extraits ou plages explicites."""
    dynamic_fns, importlib_mods, subprocess_mods, builtins_mods = _collect_import_aliases(
        [*tree.body, *extracted_nodes]
    )
    for root in extracted_nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Call) and _is_dynamic_call(
                node, dynamic_fns, importlib_mods, subprocess_mods, builtins_mods
            ):
                return True
    if line_ranges:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                lineno = getattr(node, "lineno", 0)
                if any(s <= lineno <= e for s, e in line_ranges) and _is_dynamic_call(
                    node, dynamic_fns, importlib_mods, subprocess_mods, builtins_mods
                ):
                    return True
    return False


def extract_python_slices_with_confidence(
    source: str,
    symbols: Sequence[str] = (),
    line_ranges: Sequence[Tuple[int, int]] = (),
) -> Tuple[str, str]:
    """Extrait imports et symboles ciblés via AST et qualifie la confiance (EXTRACTED/INFERRED)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        text = extract_text_slices(source, line_ranges) if line_ranges else ""
        return text, CONFIDENCE_INFERRED

    ranges: List[Tuple[int, int]] = []
    import_nodes: List[ast.AST] = []
    extracted_nodes: List[ast.AST] = []
    sym_set = set(symbols)
    symbol_resolved = False

    # 1. Imports top-level
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))
            import_nodes.append(node)
            extracted_nodes.append(node)
            if sym_set:
                if isinstance(node, ast.Import) and any(
                    (a.asname or a.name.split(".", 1)[0]) in sym_set or a.name in sym_set for a in node.names
                ):
                    symbol_resolved = True
                elif isinstance(node, ast.ImportFrom) and any(
                    (a.asname or a.name) in sym_set for a in node.names
                ):
                    symbol_resolved = True

    # 2. Symboles ciblés
    if sym_set:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name in sym_set:
                    ranges.append((_node_start_lineno(node), getattr(node, "end_lineno", node.lineno)))
                    extracted_nodes.append(node)
                    symbol_resolved = True
                if isinstance(node, ast.ClassDef):
                    for child in node.body:
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            if child.name in sym_set or f"{node.name}.{child.name}" in sym_set:
                                ranges.append((_node_start_lineno(child), getattr(child, "end_lineno", child.lineno)))
                                extracted_nodes.append(child)
                                symbol_resolved = True
            elif isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id in sym_set for t in node.targets):
                    ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))
                    extracted_nodes.append(node)
                    symbol_resolved = True
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id in sym_set:
                    ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))
                    extracted_nodes.append(node)
                    symbol_resolved = True

    # 3. Plages explicites
    ranges.extend(line_ranges)
    merged = _merge_ranges(ranges)
    if not merged:
        return "", CONFIDENCE_INFERRED
    slices = extract_text_slices(source, merged)
    if not slices:
        return "", CONFIDENCE_INFERRED

    ast_resolved = symbol_resolved or (not sym_set and not line_ranges and bool(import_nodes))
    if not ast_resolved or _nodes_have_dynamic_call(tree, extracted_nodes, line_ranges):
        return slices, CONFIDENCE_INFERRED
    return slices, CONFIDENCE_EXTRACTED


def extract_python_slices(
    source: str,
    symbols: Sequence[str] = (),
    line_ranges: Sequence[Tuple[int, int]] = (),
) -> str:
    """Extrait imports et symboles ciblés via AST, avec repli ~L si SyntaxError."""
    slices, _ = extract_python_slices_with_confidence(source, symbols=symbols, line_ranges=line_ranges)
    return slices


def _has_open_fence(text: str) -> Optional[str]:
    """Retourne les backticks d'une fence Markdown ouverte non refermée, sinon None."""
    fence_ticks: Optional[str] = None
    for line in text.splitlines():
        stripped = line.lstrip()
        if fence_ticks is None:
            m = re.match(r"^(`{3,})", stripped)
            if m:
                fence_ticks = m.group(1)
        elif re.fullmatch(r"`{" + str(len(fence_ticks)) + r",}\s*", stripped):
            fence_ticks = None
    return fence_ticks


def _truncate_markdown_bytes(content: str, max_bytes: int) -> str:
    """Tronque un Markdown à `max_bytes` UTF-8 en refermant toute fence ouverte."""
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) <= max_bytes:
        return content
    trunc_marker = f"\n[... tronqué à {max_bytes} octets ...]\n"
    marker_len = len(trunc_marker.encode("utf-8"))
    if max_bytes <= marker_len:
        return raw_bytes[: max(0, max_bytes)].decode("utf-8", errors="ignore")

    cand = raw_bytes[: max_bytes - marker_len].decode("utf-8", errors="ignore")
    open_ticks = _has_open_fence(cand)
    if not open_ticks:
        return cand + trunc_marker

    close_seq = ("\n" if cand and not cand.endswith("\n") else "") + open_ticks
    suffix_len = len((close_seq + trunc_marker).encode("utf-8"))
    if max_bytes <= suffix_len:
        return raw_bytes[:max_bytes].decode("utf-8", errors="ignore")

    cand = raw_bytes[: max_bytes - suffix_len].decode("utf-8", errors="ignore")
    while True:
        open_ticks2 = _has_open_fence(cand)
        close_seq2 = ("\n" if cand and not cand.endswith("\n") else "") + open_ticks2 if open_ticks2 else ""
        res = cand + close_seq2 + trunc_marker
        if len(res.encode("utf-8")) <= max_bytes or not cand:
            return res if len(res.encode("utf-8")) <= max_bytes else raw_bytes[:max_bytes].decode("utf-8", errors="ignore")
        cand = cand[:-1]


def _read_plan_source(plan_text_or_path: Union[str, Path]) -> Optional[str]:
    if isinstance(plan_text_or_path, Path):
        return plan_text_or_path.read_text(encoding="utf-8", errors="replace") if plan_text_or_path.is_file() else None
    text_cand = str(plan_text_or_path).strip()
    p = Path(text_cand)
    return p.read_text(encoding="utf-8", errors="replace") if ("\n" not in text_cand and p.is_file()) else text_cand


def build_context_pack(
    plan_text_or_path: Union[str, Path],
    worktree_path: Union[str, Path],
    output_path: Optional[Union[str, Path]] = None,
    max_bytes: int = DEFAULT_MAX_PACK_BYTES,
) -> Optional[Path]:
    """Adapteur I/O: génère un Context Pack borné, anti-traversal et anti-symlink (retourne None si 0 ancre)."""
    raw_text = _read_plan_source(plan_text_or_path)
    wt = Path(worktree_path).resolve()
    if raw_text is None or not wt.is_dir():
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
            slices, confidence = extract_python_slices_with_confidence(
                file_content, spec["symbols"], spec["line_ranges"]
            )
            lang = "python"
        else:
            ranges = spec["line_ranges"] or ([(1, CHANGELOG_HEAD_LINES)] if cand.name == "CHANGELOG.md" else [])
            slices = extract_text_slices(file_content, ranges) if ranges else ""
            confidence = CONFIDENCE_INFERRED
            lang = "markdown" if cand.suffix == ".md" else "text"
        if slices.strip():
            sections.append(f"## `{rel_str}` [{confidence}]\n```{lang}\n{slices}\n```")

    if not sections:
        return None
    header = f"# Context Pack (0 token LLM)\n{PACK_LEGEND}\n\n"
    full_content = _truncate_markdown_bytes(header + "\n\n".join(sections) + "\n", max_bytes)
    raw_dest = Path(output_path) if output_path else (wt / ".context_pack.md")
    if raw_dest.is_symlink() or is_symlink_or_junction(raw_dest):
        raise ValueError(f"Refusing context pack write to symlink: {raw_dest}")
    dest = Path(os.path.abspath(os.fspath(raw_dest)))
    if dest.is_symlink() or is_symlink_or_junction(dest):
        raise ValueError(f"Refusing context pack write to symlink: {dest}")
    write_text_atomic(dest, full_content)
    return dest.resolve()
