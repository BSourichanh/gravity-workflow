#!/usr/bin/env python3
"""Normalisation de chemins et protections du plugin actif, du harnais et des secrets."""

import fnmatch
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .constants import (
    BENIGN_GLOB_PROBES,
    DESTRUCTIVE_RM_TARGETS,
    HARNESS_SELF_PROTECT_PATTERNS,
    SECRET_GLOB_PROBES,
    SENSITIVE_PATH_PATTERNS,
)

DEFAULT_HOOKS_DIR = Path(__file__).resolve().parent.parent
HOOKS_DIR = DEFAULT_HOOKS_DIR


def _get_hooks_dir() -> Path:
    """Retourne `HOOKS_DIR` en respectant un éventuel monkeypatch sur `safety_policy.HOOKS_DIR`."""
    if HOOKS_DIR != DEFAULT_HOOKS_DIR:
        return HOOKS_DIR
    sp = sys.modules.get("safety_policy")
    if sp is not None:
        val = getattr(sp, "HOOKS_DIR", None)
        if isinstance(val, Path):
            return val
    return HOOKS_DIR


def normalize_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip().strip("\"'")
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    if norm == ".":
        return ""
    if norm.startswith("./"):
        norm = norm[2:]
    return norm


def matches_any(path: str, patterns: List[re.Pattern]) -> bool:
    norm = normalize_path(path)
    if not norm:
        return False
    return any(p.search(norm) for p in patterns)


def _find_first_glob_index(norm_raw: str) -> int:
    """Retourne l'index du premier métacaractère glob (`*`, `?`, ou `[...]` dans un segment), ou -1."""
    positions = [idx for idx in (norm_raw.find("*"), norm_raw.find("?")) if idx != -1]
    search_from = 0
    while True:
        lb = norm_raw.find("[", search_from)
        if lb == -1:
            break
        seg_end = norm_raw.find("/", lb)
        if seg_end == -1:
            seg_end = len(norm_raw)
        rb = norm_raw.find("]", lb + 1, seg_end)
        if rb != -1 and rb > lb + 1:
            positions.append(lb)
            break
        search_from = lb + 1
    return min(positions) if positions else -1


def _split_glob_prefix(cleaned: str) -> Tuple[str, List[str]]:
    """Sépare un chemin contenant `*`, `?` ou `[...]` en `(préfixe_sans_glob, segments_glob)`."""
    norm_raw = cleaned.replace("\\", "/")
    first_glob = _find_first_glob_index(norm_raw)
    if first_glob == -1:
        return cleaned, []
    before = norm_raw[:first_glob]
    if "/" in before:
        prefix = before.rsplit("/", 1)[0]
        if not prefix and norm_raw.startswith("/"):
            prefix = "/"
        elif len(prefix) == 2 and prefix[1] == ":" and prefix[0].isalpha():
            prefix = prefix + "/"
        tail = norm_raw[len(prefix) :].lstrip("/")
    else:
        prefix = "."
        tail = norm_raw
    glob_parts = [part for part in tail.split("/") if part and part != "."]
    return prefix, glob_parts


def _collapse_glob_parts(resolved: Path, glob_parts: List[str]) -> Tuple[Path, List[str]]:
    """Normalise les segments `..` dans `glob_parts` en ajustant `resolved` si nécessaire."""
    if ".." not in glob_parts:
        return resolved, glob_parts
    collapsed: List[str] = []
    root = resolved
    for part in glob_parts:
        if part == "..":
            if collapsed:
                if collapsed[-1] != "**":
                    collapsed.pop()
            elif root.parent != root:
                root = root.parent
        else:
            collapsed.append(part)
    return root, collapsed


def _glob_matches_parts(
    glob_parts: List[str], rel_parts: Tuple[str, ...], *, allow_descendants: bool = False
) -> bool:
    """Vérifie segment par segment si `glob_parts` correspond à `rel_parts` (supporte `**` et littéraux `[...]`)."""
    if not glob_parts or not rel_parts:
        return False
    g_len, r_len = len(glob_parts), len(rel_parts)
    memo: dict[Tuple[int, int], bool] = {}

    def _match(gi: int, ri: int) -> bool:
        key = (gi, ri)
        if key in memo:
            return memo[key]
        if ri == r_len:
            if gi == g_len:
                res = True
            elif glob_parts[gi] == "**":
                res = _match(gi + 1, ri)
            else:
                res = allow_descendants
            memo[key] = res
            return res
        if gi == g_len:
            memo[key] = False
            return False
        gp = glob_parts[gi]
        if gp == "**":
            res = _match(gi + 1, ri) or _match(gi, ri + 1)
        else:
            gp_norm = os.path.normcase(gp)
            seg_ok = rel_parts[ri] == gp_norm or fnmatch.fnmatchcase(rel_parts[ri], gp_norm)
            res = seg_ok and _match(gi + 1, ri + 1)
        memo[key] = res
        return res

    return _match(0, 0)


def _resolve_candidate_path_and_glob(
    path: str, ws_root: Optional[Path] = None, hooks_dir: Optional[Path] = None
) -> Tuple[Optional[Path], List[str]]:
    """Résout un candidat chemin (ou son plus long préfixe sans glob `*`/`?`) sans lever `RuntimeError`."""
    cleaned = str(path or "").strip().strip("\"'")
    if not cleaned or any(ch in cleaned for ch in "<>|\r\n\x00"):
        return None, []
    prefix, glob_parts = _split_glob_prefix(cleaned)
    if not prefix:
        return None, []
    try:
        active_hooks_dir = hooks_dir if hooks_dir is not None else _get_hooks_dir()
        candidate = Path(os.path.expanduser(prefix))
        if not candidate.is_absolute():
            base = ws_root if ws_root is not None else active_hooks_dir.parent
            candidate = base / candidate
        return Path(os.path.normcase(str(candidate.resolve()))), glob_parts
    except (OSError, ValueError, RuntimeError):
        return None, []


def _resolve_candidate_path(
    path: str, ws_root: Optional[Path] = None, hooks_dir: Optional[Path] = None
) -> Optional[Path]:
    """Résout un candidat chemin sans lever `RuntimeError` sur un tilde non résolvable (`~10.1`)."""
    resolved, _ = _resolve_candidate_path_and_glob(path, ws_root, hooks_dir)
    return resolved


def _is_active_plugin_protected_path(path: str, ws_root: Optional[Path] = None) -> bool:
    """Vérifie si `path` pointe réellement vers le plugin Gravity actif (`hooks.json` ou `hooks/`)."""
    hooks_dir = _get_hooks_dir()
    resolved, glob_parts = _resolve_candidate_path_and_glob(path, ws_root, hooks_dir)
    if resolved is None:
        return False
    try:
        resolved, glob_parts = _collapse_glob_parts(resolved, glob_parts)
        active_hooks_dir = Path(os.path.normcase(str(hooks_dir.resolve())))
        active_hooks_json = Path(os.path.normcase(str((hooks_dir.parent / "hooks.json").resolve())))
        if (
            resolved == active_hooks_json
            or resolved == active_hooks_dir
            or active_hooks_dir in resolved.parents
        ):
            return True
        if glob_parts:
            if resolved in active_hooks_json.parents and _glob_matches_parts(
                glob_parts, active_hooks_json.relative_to(resolved).parts
            ):
                return True
            if resolved in active_hooks_dir.parents and _glob_matches_parts(
                glob_parts, active_hooks_dir.relative_to(resolved).parts, allow_descendants=True
            ):
                return True
        return False
    except (OSError, ValueError, RuntimeError):
        return False


def _is_active_plugin_root_path(path: str, ws_root: Optional[Path] = None) -> bool:
    """Vérifie si `path` cible la racine entière du plugin Gravity actif (pour bloquer rm/mv/rmtree)."""
    hooks_dir = _get_hooks_dir()
    resolved, glob_parts = _resolve_candidate_path_and_glob(path, ws_root, hooks_dir)
    if resolved is None:
        return False
    try:
        resolved, glob_parts = _collapse_glob_parts(resolved, glob_parts)
        active_root = Path(os.path.normcase(str(hooks_dir.parent.resolve())))
        if not glob_parts:
            return resolved == active_root
        if resolved == active_root:
            return glob_parts[0] in ("*", "**")
        if resolved in active_root.parents:
            rel_root = active_root.relative_to(resolved).parts
            if _glob_matches_parts(glob_parts, rel_root):
                return True
            if glob_parts[-1] in ("*", "**") and _glob_matches_parts(glob_parts[:-1], rel_root):
                return True
        return False
    except (OSError, ValueError, RuntimeError):
        return False


def is_harness_protected(path: str, ws_root: Optional[Path] = None) -> bool:
    """Retourne True si `path` cible un fichier protégé du harnais Gravity actif ou du workspace."""
    return matches_any(path, HARNESS_SELF_PROTECT_PATTERNS) or _is_active_plugin_protected_path(
        path, ws_root
    )


def _is_destructive_target(tok: str) -> bool:
    cleaned = tok.replace("\\", "/").strip().strip("\"'")
    if not cleaned:
        return False
    upper = cleaned.upper()
    if upper in {t.upper() for t in DESTRUCTIVE_RM_TARGETS}:
        return True
    if re.match(r"^[A-Za-z]:(?:/(?:\*)?)?$", cleaned):
        return True
    if ".." in cleaned.split("/"):
        return True
    return False


def _is_secret_matching_glob(raw_tok: str) -> bool:
    """Retourne True si le glob `raw_tok` cible spécifiquement un nom de fichier sensible."""
    cleaned = raw_tok.replace("\\", "/").strip().strip("\"'")
    if not cleaned or not any(ch in cleaned for ch in "*?["):
        return False
    base = posixpath.basename(cleaned.rstrip("/")).lower()
    if not base or not any(ch in base for ch in "*?["):
        return False
    if any(fnmatch.fnmatchcase(probe, base) for probe in BENIGN_GLOB_PROBES):
        return False
    return any(fnmatch.fnmatchcase(probe, base) for probe in SECRET_GLOB_PROBES)


def _token_hits_secret(tok: str) -> bool:
    """Vérifie si un jeton de chemin (ou sous-composant `=`/`:`/`,`/`@`) cible un fichier sensible."""
    cleaned = tok.strip().strip("\"'")
    if not cleaned:
        return False
    raw_cands: List[str] = [cleaned, cleaned.strip(",:[]{}()<>")]
    if "=" in cleaned:
        rhs = cleaned.split("=", 1)[1]
        raw_cands.extend([rhs, rhs.strip(",:[]{}()<>\"'")])
    if ":" in cleaned:
        lhs, rhs = cleaned.split(":", 1)
        if not (len(lhs) == 1 and lhs.isalpha()):
            raw_cands.extend([rhs, rhs.strip(",:[]{}()<>\"'")])
    if "," in cleaned:
        for piece in cleaned.split(","):
            raw_cands.append(piece.strip(",:[]{}()<>\"'"))
    candidates: List[str] = []
    for cand in raw_cands:
        if not cand:
            continue
        candidates.append(cand)
        if cand.startswith("@") and len(cand) > 1:
            candidates.append(cand[1:].strip("\"'"))
    for cand in candidates:
        if cand and matches_any(cand, SENSITIVE_PATH_PATTERNS):
            return True
    return False
