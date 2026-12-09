# SPDX-License-Identifier: MIT
"""Public packaging and license metadata checks."""

from __future__ import annotations

import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestPackagingMetadata(unittest.TestCase):
    def test_license_and_patents_files_exist(self) -> None:
        license_file = REPO_ROOT / "LICENSE"
        patents_file = REPO_ROOT / "PATENTS.md"
        pyproject_file = REPO_ROOT / "pyproject.toml"

        self.assertTrue(license_file.is_file(), "LICENSE must exist at repository root")
        self.assertTrue(patents_file.is_file(), "PATENTS.md must exist at repository root")
        self.assertTrue(pyproject_file.is_file(), "pyproject.toml must exist at repository root")

        lic_text = license_file.read_text(encoding="utf-8")
        pat_text = patents_file.read_text(encoding="utf-8")
        pyp_text = pyproject_file.read_text(encoding="utf-8")

        self.assertIn("MIT License", lic_text)
        self.assertIn("MIT License", pat_text)
        self.assertIn('license = "MIT"', pyp_text)
        self.assertIn('license-files = ["LICENSE", "PATENTS.md"]', pyp_text)
        self.assertIn("dependencies = []", pyp_text)


if __name__ == "__main__":
    unittest.main()
