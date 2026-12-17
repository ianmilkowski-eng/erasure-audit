# SPDX-License-Identifier: MIT
"""Exercise the local demo without writing to the checkout."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import erasure_audit


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "http_namespace_staging_audit.py"


class TestHttpExample(unittest.TestCase):
    def test_demo_writes_to_working_directory_or_selected_folder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="http demo ") as tmp:
            root = Path(tmp).resolve()
            script = root / "checkout" / "examples" / EXAMPLE.name
            script.parent.mkdir(parents=True)
            shutil.copyfile(EXAMPLE, script)
            published = root / "checkout" / "runs"
            published.mkdir()
            marker = published / "http_staging_before.json"
            marker.write_text("saved example", encoding="utf-8")

            # Keep the same package under test even with PYTHONPATH=src and a new cwd.
            env = dict(os.environ, PYTHONPATH=str(Path(erasure_audit.__file__).resolve().parents[1]))
            cmd = [sys.executable, str(script), "--run-audit"]
            for extra, directory in [
                ([], root / "audit-output"),
                (["--output-dir", "new results"], root / "new results"),
            ]:
                with self.subTest(directory=directory):
                    proc = subprocess.run(
                        cmd + extra, cwd=root, env=env, text=True, capture_output=True, timeout=60
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn(str(directory), proc.stdout)
                    before = json.loads((directory / "http_staging_before.json").read_text(encoding="utf-8"))
                    after = json.loads((directory / "http_staging_after.json").read_text(encoding="utf-8"))
                    self.assertEqual(before["verdict"], "FAIL: LEAK")
                    self.assertEqual((before["update_leaks"], before["warm_cache_leaks"]), (3, 10))
                    self.assertEqual(after["verdict"], "PASS")
                    self.assertEqual((after["update_leaks"], after["warm_cache_leaks"]), (0, 0))
                    self.assertTrue((directory / "http_staging_diff.md").is_file())

            refused = subprocess.run(
                cmd + ["--output-dir", str(published)], cwd=root, env=env, text=True, capture_output=True, timeout=60
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("--output-dir", refused.stderr)
            self.assertEqual(list(published.iterdir()), [marker])
            self.assertEqual(marker.read_text(encoding="utf-8"), "saved example")
