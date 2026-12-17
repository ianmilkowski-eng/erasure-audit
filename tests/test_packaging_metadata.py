# SPDX-License-Identifier: MIT
"""Public packaging, pure MIT license, and clean example dependency checks."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from erasure_audit import __version__


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestPackagingMetadata(unittest.TestCase):
    def test_pure_mit_license_and_version_sync(self) -> None:
        license_file = REPO_ROOT / "LICENSE"
        patents_file = REPO_ROOT / "PATENTS.md"
        pyproject_file = REPO_ROOT / "pyproject.toml"
        suite_file = REPO_ROOT / "src" / "erasure_audit" / "data" / "core_10_synthetic.json"
        badges_dir = REPO_ROOT / ".github" / "badges"

        self.assertTrue(license_file.is_file(), "LICENSE must exist at repository root")
        self.assertFalse(patents_file.exists(), "PATENTS.md should not be bundled in pure MIT repo")
        self.assertFalse(badges_dir.exists(), "Unused .github/badges directory should be removed")
        self.assertTrue(pyproject_file.is_file(), "pyproject.toml must exist at repository root")

        lic_text = license_file.read_text(encoding="utf-8")
        pyp_text = pyproject_file.read_text(encoding="utf-8")
        suite_data = json.loads(suite_file.read_text(encoding="utf-8"))

        self.assertIn("MIT License", lic_text)
        self.assertIn('license = "MIT"', pyp_text)
        self.assertIn('license-files = ["LICENSE"]', pyp_text)
        self.assertNotIn("PATENTS.md", pyp_text)
        self.assertIn(f'version = "{__version__}"', pyp_text)
        self.assertIn("dependencies = []", pyp_text)
        self.assertEqual(suite_data.get("license"), "MIT")

    def test_non_chroma_examples_have_no_chromadb_import(self) -> None:
        for fname in (
            "lancedb_merge_insert_audit.py",
            "qdrant_upsert_audit.py",
            "llamaindex_docstore_audit.py",
            "langgraph_store_audit.py",
            "_local_embedder.py",
        ):
            text = (REPO_ROOT / "examples" / fname).read_text(encoding="utf-8")
            self.assertNotIn("chromadb", text, f"{fname} must not depend on chromadb")


if __name__ == "__main__":
    unittest.main()
