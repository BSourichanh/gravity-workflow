#!/usr/bin/env python3
"""Tests unitaires du contrat adversarial P1 de plugin/agents/reviewer.md."""

import unittest

from _unit_helpers import PLUGIN_ROOT, ensure_plugin_paths

ensure_plugin_paths()

from _shared.validator_core import Report, parse_frontmatter  # noqa: E402
from validators.base import FORBIDDEN_READONLY_TOOLS, validate_agent_file  # noqa: E402


class TestReviewerAdversarialP1(unittest.TestCase):
    """Vérifie le durcissement adversarial P1 et les invariants de reviewer.md."""

    def _load_reviewer(self) -> tuple[bytes, str, dict, str]:
        reviewer_path = PLUGIN_ROOT / "agents" / "reviewer.md"
        raw = reviewer_path.read_bytes()
        text = raw.decode("utf-8")
        meta, body = parse_frontmatter(text)
        return raw, text, meta, body

    def test_frontmatter_readonly_and_encoding_preserved(self) -> None:
        raw, _text, meta, _body = self._load_reviewer()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "reviewer.md ne doit pas contenir de BOM UTF-8")
        self.assertNotIn(b"\r", raw, "reviewer.md doit utiliser uniquement LF")

        self.assertEqual(meta.get("name"), "reviewer")
        self.assertEqual(meta.get("model"), "pro")
        self.assertEqual(meta.get("subagent"), "true")
        self.assertEqual(meta.get("mainAgent"), "false")
        self.assertEqual(meta.get("commandExecutionPolicy"), "sandbox")
        self.assertEqual(meta.get("inheritMcp"), "false")
        self.assertEqual(meta.get("inheritCustomizations"), "true")

        tools = meta.get("tools", [])
        self.assertEqual(tools, ["read_file", "grep_search", "find_by_name", "list_dir", "send_message"])
        self.assertFalse(FORBIDDEN_READONLY_TOOLS.intersection(set(tools)))

        report = Report()
        validate_agent_file(PLUGIN_ROOT / "agents" / "reviewer.md", report, readonly=True, prefer_pro=True)
        self.assertTrue(report.ok(strict=True), f"Erreurs/warnings reviewer.md: {report.errors} {report.warnings}")

    def test_adversarial_p1_clauses_and_proof_or_silence(self) -> None:
        _raw, _text, _meta, body = self._load_reviewer()
        self.assertIn("## Protocole d'audit obligatoire", body)
        self.assertIn("## Règle de verdict", body)

        # Posture adversariale P1
        self.assertIn("Posture adversariale `P1`", body)
        self.assertIn("trouve ce qui casse sans présumer le raisonnement de l'auteur", body)

        # Preuve ou Silence & verdict strict préservés
        self.assertIn("**Preuve ou Silence**", body)
        self.assertIn("**Emplacement**", body)
        self.assertIn("**Preuve**", body)
        self.assertIn("**Règle violée**", body)
        self.assertIn("Retourne `FAIL` dès qu'au moins un `BLOCKER` ou un `MAJOR` est prouvé.", body)
        self.assertIn("Retourne `PASS` uniquement si `blockers` et `majors` sont tous deux vides.", body)

        # Contrôle anti-happy-path en MAJOR
        self.assertIn("anti-*happy-path*", body)
        self.assertRegex(
            body,
            r"anti-\*happy-path\*.*MAJOR.*injecte l'état final.*chaîne réelle",
        )

        # Contrôle validation avant effets de bord en MAJOR
        self.assertIn("validation-avant-effets-de-bord", body)
        self.assertRegex(
            body,
            r"validation-avant-effets-de-bord.*MAJOR.*mutation ou consommation.*avant la validation",
        )

        # Grille de sévérité reflète bien les deux critères en MAJOR
        grid_idx = body.index("6. **Grille de sévérité**")
        caveman_idx = body.index("7. **Concision Caveman**")
        grid_block = body[grid_idx:caveman_idx]
        self.assertIn("`MAJOR`", grid_block)
        self.assertIn("injectant l'état final", grid_block)
        self.assertIn("avant validation des préconditions", grid_block)


if __name__ == "__main__":
    unittest.main()
