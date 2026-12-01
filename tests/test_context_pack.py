#!/usr/bin/env python3
"""Tests unitaires pour `plugin/workflows/context_pack.py` (100 % stdlib)."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

from _unit_helpers import WorkflowEnvTestCase, ensure_plugin_paths

PLUGIN_ROOT = ensure_plugin_paths()
WORKFLOWS_DIR = str((PLUGIN_ROOT / "workflows").resolve())
if WORKFLOWS_DIR not in sys.path:
    sys.path.insert(0, WORKFLOWS_DIR)

import context_pack  # noqa: E402


class TestContextPackDomain(unittest.TestCase):
    def test_parse_task_anchors_with_section(self) -> None:
        md = """# Task Plan
## Ancres exactes
- `plugin/app.py::main (~L10-L40)` — *entrypoint*
- `plugin/app.py::helper (~L60-L80)` — *helper*
- `plugin/lib.py::Config` — *config class*
- `docs/guide.md (~L1-L20)` — *doc*
- `CHANGELOG.md` — *changelog*

## Invariants
- stdlib only
"""
        anchors = context_pack.parse_task_anchors(md)
        self.assertIn("plugin/app.py", anchors)
        self.assertEqual(anchors["plugin/app.py"]["symbols"], ["main", "helper"])
        self.assertEqual(anchors["plugin/app.py"]["line_ranges"], [(10, 40), (60, 80)])

        self.assertIn("plugin/lib.py", anchors)
        self.assertEqual(anchors["plugin/lib.py"]["symbols"], ["Config"])

        self.assertIn("docs/guide.md", anchors)
        self.assertEqual(anchors["docs/guide.md"]["line_ranges"], [(1, 20)])

        self.assertIn("CHANGELOG.md", anchors)
        self.assertEqual(anchors["CHANGELOG.md"]["line_ranges"], [(1, context_pack.CHANGELOG_HEAD_LINES)])

    def test_parse_task_anchors_fallback_without_section(self) -> None:
        md = """
- `src/core.py::run (~L5-L15)`
"""
        anchors = context_pack.parse_task_anchors(md)
        self.assertIn("src/core.py", anchors)
        self.assertEqual(anchors["src/core.py"]["symbols"], ["run"])
        self.assertEqual(anchors["src/core.py"]["line_ranges"], [(5, 15)])

    def test_extract_text_slices_and_merging(self) -> None:
        content = "\n".join(f"line_{i}" for i in range(1, 31))
        # overlapping / contiguous ranges (1, 5) and (4, 10) -> (1, 10)
        res = context_pack.extract_text_slices(content, [(1, 5), (4, 10), (20, 25)])
        self.assertIn("L1: line_1", res)
        self.assertIn("L10: line_10", res)
        self.assertIn("...\nL20: line_20", res)
        self.assertIn("L25: line_25", res)
        self.assertNotIn("line_15", res)

    def test_extract_python_slices_ast_imports_and_symbols(self) -> None:
        source = """import os
from sys import path

CONSTANT = 42

def first_func():
    return 1

class MyClass:
    def method_one(self):
        pass

def unused_func():
    return 99
"""
        slices = context_pack.extract_python_slices(source, symbols=["CONSTANT", "MyClass"])
        # Should include imports, CONSTANT, MyClass and its method
        self.assertIn("L1: import os", slices)
        self.assertIn("L2: from sys import path", slices)
        self.assertIn("CONSTANT = 42", slices)
        self.assertIn("class MyClass:", slices)
        self.assertIn("def method_one", slices)
        self.assertNotIn("def unused_func", slices)

    def test_extract_python_slices_syntax_error_fallback(self) -> None:
        broken_source = """def broken(:
    invalid python syntax
    line 3
    line 4
"""
        # Falls back to line ranges
        slices = context_pack.extract_python_slices(broken_source, symbols=["broken"], line_ranges=[(2, 3)])
        self.assertIn("L2:     invalid python syntax", slices)
        self.assertIn("L3:     line 3", slices)
        self.assertNotIn("line 4", slices)

        # If no line ranges on syntax error, returns empty string
        empty = context_pack.extract_python_slices(broken_source, symbols=["broken"])
        self.assertEqual(empty, "")

    def test_parse_task_anchors_comma_ranges_secondary_symbols_and_h3(self) -> None:
        md = """## Ancres exactes

### Backend
- `plugin/workflows/context_pack.py::parse_task_anchors (~L13-L60)`, `extract_python_slices (~L115-L145, ~L191-L205)` — ignorer `dest.is_symlink()`
- `plugin/workflows/swarm_wave.py::_run_git (~L45-L68)` & `_parse_verify_summaries (~L390-L396, ~L554-L568)` — nettoyer `BUILDER_HYGIENE_DIRECTIVE`

### Docs
- `docs/guide.md (~L62-L81, ~L191-L205)` — plages multiples

## Invariants
- `should_not_be_parsed.py (~L1-L5)`
"""
        anchors = context_pack.parse_task_anchors(md)
        self.assertNotIn("should_not_be_parsed.py", anchors)
        self.assertNotIn("extract_python_slices", anchors)
        self.assertNotIn("_parse_verify_summaries", anchors)
        self.assertNotIn("dest.is_symlink()", anchors)
        self.assertEqual(
            anchors["plugin/workflows/context_pack.py"]["symbols"],
            ["parse_task_anchors", "extract_python_slices"],
        )
        self.assertEqual(
            anchors["plugin/workflows/context_pack.py"]["line_ranges"],
            [(13, 60), (115, 145), (191, 205)],
        )
        self.assertEqual(
            anchors["plugin/workflows/swarm_wave.py"]["symbols"],
            ["_run_git", "_parse_verify_summaries"],
        )
        self.assertEqual(
            anchors["plugin/workflows/swarm_wave.py"]["line_ranges"],
            [(45, 68), (390, 396), (554, 568)],
        )
        self.assertEqual(anchors["docs/guide.md"]["line_ranges"], [(62, 81), (191, 205)])

    def test_extract_python_slices_includes_decorators(self) -> None:
        source = """from dataclasses import dataclass

@dataclass(frozen=True)
class Item:
    name: str

    @property
    def label(self) -> str:
        return self.name

def other():
    pass
"""
        cls_slice = context_pack.extract_python_slices(source, symbols=["Item"])
        self.assertIn("@dataclass(frozen=True)", cls_slice)
        self.assertIn("class Item:", cls_slice)
        self.assertNotIn("def other", cls_slice)

        prop_slice = context_pack.extract_python_slices(source, symbols=["Item.label"])
        self.assertIn("@property", prop_slice)
        self.assertIn("def label(self)", prop_slice)
        self.assertNotIn("@dataclass", prop_slice)

    def test_extract_python_slices_with_confidence_extracted_and_inferred(self) -> None:
        source = """import importlib
import json
import subprocess

def clean_parse(raw: str):
    return json.loads(raw)

def dyn_getattr(obj, attr: str):
    return getattr(obj, attr)

def dyn_subprocess():
    return subprocess.run(["echo", "ok"])

def dyn_import(name: str):
    return importlib.import_module(name)

def dyn_eval(expr: str):
    return eval(expr)

def dyn_exec(code: str):
    exec(code)

def dyn_builtins(obj):
    setattr(obj, "x", 1)
    delattr(obj, "x")
    return __import__("math")
"""
        slices, conf = context_pack.extract_python_slices_with_confidence(source, symbols=["clean_parse"])
        self.assertEqual(conf, "EXTRACTED")
        self.assertEqual(slices, context_pack.extract_python_slices(source, symbols=["clean_parse"]))
        self.assertIn("def clean_parse", slices)

        # ~L alone (even with top-level imports present) -> INFERRED
        _, conf_lines = context_pack.extract_python_slices_with_confidence(source, line_ranges=[(5, 6)])
        self.assertEqual(conf_lines, "INFERRED")

        # Unresolved symbol + ~L -> INFERRED
        _, conf_missing = context_pack.extract_python_slices_with_confidence(
            source, symbols=["nonexistent"], line_ranges=[(5, 6)]
        )
        self.assertEqual(conf_missing, "INFERRED")

        # Dynamic calls inside extracted node -> INFERRED
        for dyn_sym in ("dyn_getattr", "dyn_subprocess", "dyn_import", "dyn_eval", "dyn_exec", "dyn_builtins"):
            _, conf_dyn = context_pack.extract_python_slices_with_confidence(source, symbols=[dyn_sym])
            self.assertEqual(conf_dyn, "INFERRED", f"Expected INFERRED for {dyn_sym}")

        # SyntaxError fallback -> INFERRED
        broken = "def broken(:\n    x = 1\n"
        broken_slice, conf_broken = context_pack.extract_python_slices_with_confidence(
            broken, symbols=["broken"], line_ranges=[(1, 2)]
        )
        self.assertEqual(conf_broken, "INFERRED")
        self.assertIn("L1: def broken(:", broken_slice)


class TestContextPackIO(WorkflowEnvTestCase):
    def test_build_context_pack_normal_and_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            wt.mkdir()
            (wt / "app.py").write_text("import json\n\nVAR = 1\n\ndef run():\n    return VAR\n", encoding="utf-8")
            (wt / "CHANGELOG.md").write_text("# Changelog\nLine 2\n", encoding="utf-8")

            plan = wt / "task.md"
            plan.write_text(
                "## Ancres exactes\n"
                "- `app.py::run (~L1-L5)`\n"
                "- `CHANGELOG.md`\n",
                encoding="utf-8",
            )

            out_pack = Path(tmp) / "out" / "pack.md"
            res = context_pack.build_context_pack(plan, wt, output_path=out_pack)
            self.assertIsNotNone(res)
            self.assertEqual(res, out_pack)
            self.assertTrue(out_pack.is_file())
            content = out_pack.read_text(encoding="utf-8")
            self.assertIn("## `app.py`", content)
            self.assertIn("import json", content)
            self.assertIn("def run():", content)
            self.assertIn("## `CHANGELOG.md`", content)
            self.assertIn("# Changelog", content)

    def test_build_context_pack_zero_anchors_returns_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            wt.mkdir()
            plan = wt / "task.md"
            plan.write_text("# No anchors here\n", encoding="utf-8")

            res = context_pack.build_context_pack(plan, wt)
            self.assertIsNone(res)

    def test_build_context_pack_anti_traversal_and_anti_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            wt.mkdir()
            outside = Path(tmp) / "secret.txt"
            outside.write_text("SECRET_DATA", encoding="utf-8")

            # Symlink inside worktree pointing outside
            try:
                os.symlink(outside, wt / "symlink.py")
            except OSError:
                pass

            plan = wt / "task.md"
            plan.write_text(
                "## Ancres exactes\n"
                "- `../secret.txt (~L1-L2)`\n"
                "- `/etc/passwd (~L1-L2)`\n"
                "- `symlink.py::foo (~L1-L2)`\n",
                encoding="utf-8",
            )

            res = context_pack.build_context_pack(plan, wt)
            self.assertIsNone(res, "Traversal and symlink anchors must be skipped, returning None when 0 valid anchors")

    def test_build_context_pack_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            wt.mkdir()
            long_content = "\n".join(f"line_{i} = 'large content {i}'" for i in range(1, 200))
            (wt / "big.py").write_text(long_content, encoding="utf-8")

            plan = wt / "task.md"
            plan.write_text("## Ancres exactes\n- `big.py (~L1-L150)`\n", encoding="utf-8")

            out_pack = Path(tmp) / "pack.md"
            res = context_pack.build_context_pack(plan, wt, output_path=out_pack, max_bytes=300)
            self.assertIsNotNone(res)
            raw = out_pack.read_bytes()
            self.assertLessEqual(len(raw), 300)
            decoded = raw.decode("utf-8", errors="replace")
            self.assertIn("tronqué", decoded)
            self.assertIn("300 octets", decoded)
            self.assertIsNone(context_pack._has_open_fence(decoded))
            self.assertIn("\n```", decoded)

    def test_build_context_pack_rejects_output_path_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            wt.mkdir()
            (wt / "app.py").write_text("X = 1\n", encoding="utf-8")
            plan = wt / "task.md"
            plan.write_text("## Ancres exactes\n- `app.py (~L1-L1)`\n", encoding="utf-8")

            victim = Path(tmp) / "victim.txt"
            victim.write_text("ORIGINAL", encoding="utf-8")
            out_link = Path(tmp) / "out_link.md"
            try:
                os.symlink(victim, out_link)
            except OSError:
                return
            with self.assertRaises(ValueError):
                context_pack.build_context_pack(plan, wt, output_path=out_link)
            self.assertEqual(victim.read_text(encoding="utf-8"), "ORIGINAL")

    def test_build_context_pack_confidence_badges_and_legend(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            wt.mkdir()
            (wt / "pure.py").write_text(
                "import json\n\ndef ok():\n    return json.dumps({})\n", encoding="utf-8"
            )
            (wt / "lines_only.py").write_text("import os\n\nX = 1\nY = 2\n", encoding="utf-8")
            (wt / "dyn.py").write_text(
                "import importlib\n\ndef load(m):\n    return importlib.import_module(m)\n",
                encoding="utf-8",
            )
            (wt / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
            (wt / "notes.md").write_text("# Notes\nSome text\n", encoding="utf-8")
            (wt / "CHANGELOG.md").write_text("# Changelog\n## [Unreleased]\n", encoding="utf-8")

            plan = wt / "task.md"
            plan.write_text(
                "## Ancres exactes\n"
                "- `pure.py::ok`\n"
                "- `lines_only.py (~L3-L4)`\n"
                "- `dyn.py::load`\n"
                "- `broken.py::bad (~L1-L2)`\n"
                "- `notes.md (~L1-L2)`\n"
                "- `CHANGELOG.md`\n",
                encoding="utf-8",
            )

            out_pack = Path(tmp) / "pack.md"
            res = context_pack.build_context_pack(plan, wt, output_path=out_pack)
            self.assertIsNotNone(res)
            content = out_pack.read_text(encoding="utf-8")
            lines = content.splitlines()
            self.assertEqual(lines[0], "# Context Pack (0 token LLM)")
            self.assertEqual(
                lines[1],
                "> Légende : [EXTRACTED] = AST statique résolu ; [INFERRED] = plage ~L, repli texte ou appel dynamique.",
            )
            self.assertIn("## `pure.py` [EXTRACTED]", content)
            self.assertIn("## `lines_only.py` [INFERRED]", content)
            self.assertIn("## `dyn.py` [INFERRED]", content)
            self.assertIn("## `broken.py` [INFERRED]", content)
            self.assertIn("## `notes.md` [INFERRED]", content)
            self.assertIn("## `CHANGELOG.md` [INFERRED]", content)

    def test_build_context_pack_default_24k_byte_cap_and_fence_closure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            wt.mkdir()
            huge_body = "\n".join(f"    item_{i} = 'payload_{i}_" + ("x" * 60) + "'" for i in range(400))
            (wt / "huge.py").write_text(f"def big_fn():\n{huge_body}\n", encoding="utf-8")

            plan = wt / "task.md"
            plan.write_text("## Ancres exactes\n- `huge.py::big_fn`\n", encoding="utf-8")

            out_pack = Path(tmp) / "pack_24k.md"
            res = context_pack.build_context_pack(plan, wt, output_path=out_pack)
            self.assertIsNotNone(res)
            raw = out_pack.read_bytes()
            self.assertLessEqual(len(raw), 24_000)
            decoded = raw.decode("utf-8")
            self.assertIn("24000 octets", decoded)
            self.assertIn("## `huge.py` [EXTRACTED]", decoded)
            self.assertIsNone(context_pack._has_open_fence(decoded))


if __name__ == "__main__":
    unittest.main()
