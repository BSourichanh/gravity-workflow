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
            self.assertIn("tronqué", raw.decode("utf-8", errors="replace"))
            self.assertIn("300 octets", raw.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()
