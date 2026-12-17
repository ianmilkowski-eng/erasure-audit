# SPDX-License-Identifier: MIT
"""Public packaging, pure MIT license, and clean example dependency checks."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from erasure_audit import __version__


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestPackagingMetadata(unittest.TestCase):
    def test_public_extras_are_named_individually(self) -> None:
        manifest = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        included = set()
        for line in manifest.splitlines():
            words = line.partition("#")[0].split()
            if not words:
                continue
            self.assertEqual(words[0], "include")
            for name in words[1:]:
                with self.subTest(name=name):
                    self.assertFalse(any(ch in name for ch in "*?[]"))
                    self.assertFalse(name.endswith(".local.json"))
                    self.assertTrue((REPO_ROOT / name).is_file())
                    included.add(name)
        self.assertEqual(sum(n.startswith("runs/") and n.endswith(".json") for n in included), 22)
        self.assertIn("assets/erasure_audit_demo.gif", included)
        self.assertIn("examples/http_namespace_staging_audit.py", included)
        config = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('erasure_audit = ["data/core_10_synthetic.json"]', config)

    def test_pure_mit_license_and_version_sync(self) -> None:
        license_file = REPO_ROOT / "LICENSE"
        patents_file = REPO_ROOT / "PATENTS.md"
        pyproject_file = REPO_ROOT / "pyproject.toml"
        suite_file = REPO_ROOT / "src" / "erasure_audit" / "data" / "core_10_synthetic.json"
        badges_dir = REPO_ROOT / ".github" / "badges"

        plugin_file = REPO_ROOT / ".claude-plugin" / "plugin.json"
        action_file = REPO_ROOT / "action.yml"

        self.assertTrue(license_file.is_file(), "LICENSE must exist at repository root")
        self.assertFalse(patents_file.exists(), "PATENTS.md should not be bundled in pure MIT repo")
        self.assertFalse(badges_dir.exists(), "Unused .github/badges directory should be removed")
        self.assertTrue(pyproject_file.is_file(), "pyproject.toml must exist at repository root")
        self.assertTrue(plugin_file.is_file(), ".claude-plugin/plugin.json must exist")
        self.assertTrue(action_file.is_file(), "Root action.yml must exist")

        lic_text = license_file.read_text(encoding="utf-8")
        pyp_text = pyproject_file.read_text(encoding="utf-8")
        suite_data = json.loads(suite_file.read_text(encoding="utf-8"))
        plugin_data = json.loads(plugin_file.read_text(encoding="utf-8"))
        action_text = action_file.read_text(encoding="utf-8")

        self.assertIn("MIT License", lic_text)
        self.assertIn('license = "MIT"', pyp_text)
        self.assertIn('license-files = ["LICENSE"]', pyp_text)
        self.assertNotIn("PATENTS.md", pyp_text)
        self.assertIn(f'version = "{__version__}"', pyp_text)
        self.assertEqual(plugin_data.get("version"), __version__)
        self.assertIn("dependencies = []", pyp_text)
        self.assertEqual(suite_data.get("license"), "MIT")

        # Verify action.yml never interpolates raw ${{ inputs.* }} directly inside shell run scripts
        in_run_block = False
        for line in action_text.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("run:"):
                in_run_block = True
            elif in_run_block and (len(line) - len(stripped)) <= 6 and stripped:
                in_run_block = False
            if in_run_block:
                self.assertNotIn("${{ inputs.", line, "action.yml run block must use env vars, not raw expression interpolation")

    def test_non_chroma_examples_have_no_chromadb_import(self) -> None:
        for fname in (
            "lancedb_merge_insert_audit.py",
            "qdrant_upsert_audit.py",
            "llamaindex_docstore_audit.py",
            "langgraph_store_audit.py",
            "http_namespace_staging_audit.py",
            "_local_embedder.py",
        ):
            text = (REPO_ROOT / "examples" / fname).read_text(encoding="utf-8")
            self.assertNotIn("chromadb", text, f"{fname} must not depend on chromadb")

    def test_committed_receipts_contain_no_local_home_paths(self) -> None:
        runs_dir = REPO_ROOT / "runs"
        for p in runs_dir.glob("*"):
            if p.is_file():
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("/Users/", txt, f"{p.name} must not leak local /Users/ paths")
                self.assertNotIn("/home/", txt, f"{p.name} must not leak local /home/ paths")


if __name__ == "__main__":
    unittest.main()
