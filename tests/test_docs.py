#!/usr/bin/env python3
"""Tests for the documentation drift guard (I13).

Needs neither Ghidra nor a network. Run with:  python tests/test_docs.py
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_docs  # noqa: E402
import check_egm_contracts  # noqa: E402


class DocGuardTests(unittest.TestCase):

    def test_the_guard_passes_on_the_current_tree(self):
        result = subprocess.run(
            [sys.executable, "scripts/check_docs.py", "--report"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("OK:", result.stdout)

    def test_bridge_surface_is_internally_consistent(self):
        surface = check_docs.bridge_surface()
        self.assertGreater(surface["tools"], 100)
        self.assertEqual(surface["tools"], surface["formatters"])
        # The namespace count is whatever the code has; the docs must follow
        # it, so only sanity-bound it here (check_docs compares the docs).
        self.assertGreaterEqual(surface["namespaces"], 28)
        self.assertEqual(3, surface["prompts"])
        self.assertEqual(12, surface["resources"])

    def test_a_wrong_tool_count_is_reported(self):
        surface = {"tools": 111, "formatters": 111, "namespaces": 28}
        problems = check_docs.compare_counts(
            surface, {"README.md": (99, 24), "AGENTS.md": (111, 28)})
        self.assertTrue(any("99" in problem for problem in problems))
        self.assertTrue(any("24" in problem for problem in problems))

    def test_a_formatter_gap_is_reported(self):
        surface = {"tools": 111, "formatters": 82, "namespaces": 28}
        problems = check_docs.compare_counts(surface, {"README.md": (111, 28)})
        self.assertTrue(any("FORMATTERS" in problem for problem in problems))

    def test_a_missing_doc_line_is_reported(self):
        surface = {"tools": 111, "formatters": 111, "namespaces": 28}
        problems = check_docs.compare_counts(surface, {"AGENTS.md": None})
        self.assertTrue(problems)

    def test_the_sixth_version_copy_is_not_hardcoded(self):
        self.assertTrue(check_docs.version_copy_ok())


class EgmContractGuardTests(unittest.TestCase):

    def _write_minimal_tree(self, root: Path) -> None:
        (root / "app.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
        (root / "README.md").write_text(
            "## Local Interface & Invariants\n"
            "- [app.py:hello] Entry point\n\n"
            "## Subdirectories & System Boundaries\n- None\n\n"
            "## Global Invariants\n- None\n\n"
            "## Global Side Effects\n- None\n\n"
            "## System Verification\n- Run: `pytest`\n",
            encoding="utf-8",
        )

    def test_env_virtualenvs_and_gitignored_dirs_are_pruned(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            self._write_minimal_tree(root)
            (root / ".gitignore").write_text(
                "/env/\nENV/\n/ghidra_scripts/\n", encoding="utf-8"
            )
            for env_name in ("env", "ENV"):
                ps1 = root / env_name / "bin" / "Activate.ps1"
                ps1.parent.mkdir(parents=True, exist_ok=True)
                ps1.write_text("$env:VIRTUAL_ENV='x'\n", encoding="utf-8")

            # Root-anchored /ghidra_scripts/ must NOT prune nested src/.../ghidra_scripts
            nested = root / "src" / "ghidra_scripts"
            nested.mkdir(parents=True, exist_ok=True)
            (nested / "Demo.java").write_text("public class Demo {}\n", encoding="utf-8")
            (root / "src" / "README.md").write_text(
                "# Src\n\n## Overview\nSrc\n\n"
                "## Subdirectories & Boundaries\n"
                "- ghidra_scripts: [`./ghidra_scripts/README.md`](./ghidra_scripts/README.md)\n",
                encoding="utf-8",
            )
            (nested / "README.md").write_text(
                "# Demo\n\n## Overview\nDemo\n\n"
                "## Interface\n- [Demo.java:Demo] class\n\n"
                "## Invariants\n- None\n\n"
                "## Side Effects\n- None\n\n"
                "## Verification\n- Run: `mvn test`\n",
                encoding="utf-8",
            )

            problems, counts = check_egm_contracts.check_all(root)
            self.assertEqual([], problems)
            self.assertEqual(3, counts["contracts"])

    def test_citation_after_prose_opening_bracket_is_checked(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            self._write_minimal_tree(root)
            readme = root / "README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8")
                + "\n- Range [max(0, offset), offset + limit) [app.py:nonexistentSymbol]\n",
                encoding="utf-8",
            )
            problems, _counts = check_egm_contracts.check_all(root)
            self.assertTrue(
                any("nonexistentSymbol" in problem for problem in problems),
                problems,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
