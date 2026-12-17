# SPDX-License-Identifier: MIT
"""Check the documented commands without installing optional libraries or fetching models."""

from __future__ import annotations

import ast
import re
import shlex
import unittest
from pathlib import Path

from erasure_audit.cli import _build_parser
from erasure_audit.target import load_python_target

ROOT = Path(__file__).resolve().parents[1]
GUIDES = ("README.md", "PYPI.md", "RESEARCH.md", "examples/README.md", "skills/erasure-audit/SKILL.md")


def shell_lines(guide: str):
    text = (ROOT / guide).read_text(encoding="utf-8")
    for script in re.findall(r"```(?:bash|sh)\n(.*?)\n```", text, re.DOTALL):
        for line in script.replace("\\\n", " ").splitlines():
            if line.lstrip().startswith(("erasure-audit ", "MEM0_TELEMETRY=", "python examples/")):
                yield shlex.split(line)


class TestInstructions(unittest.TestCase):
    def test_commands_use_existing_targets_and_valid_flags(self) -> None:
        parser = _build_parser()
        examples = set()
        research = set()
        for guide in GUIDES:
            commands = list(shell_lines(guide))
            self.assertTrue(commands, guide)
            for words in commands:
                with self.subTest(guide=guide, command=words):
                    if words[0] == "python":
                        self.assertTrue((ROOT / words[1]).is_file())
                        if words[1].endswith("http_namespace_staging_audit.py"):
                            self.assertIn("--run-audit", words)
                        else:
                            self.assertIn("--upstream-vectors", words)
                        continue
                    if words[0] == "MEM0_TELEMETRY=false":
                        words = words[1:]
                    self.assertEqual(words[0], "erasure-audit")
                    if "--help" in words or "--version" in words:
                        continue
                    args = parser.parse_args(words[1:])
                    for flag in ("--json", "--out", "--sarif", "--junit"):
                        if flag in words:
                            self.assertEqual(Path(words[words.index(flag) + 1]).parent, Path("audit-output"))
                    if args.command != "run":
                        continue
                    source, symbol = args.target.removeprefix("python:").rsplit(":", 1)
                    if source.startswith("erasure_audit."):
                        self.assertTrue(callable(load_python_target(args.target)))
                        continue
                    tree = ast.parse((ROOT / source).read_text(encoding="utf-8"))
                    self.assertIn(symbol, {node.name for node in tree.body if isinstance(node, ast.ClassDef)})
                    if guide == "examples/README.md":
                        examples.add(tuple(words))
                        self.assertEqual(args.fail_on_leak, args.json_out.endswith("_after.json"))
                    elif guide == "RESEARCH.md":
                        research.add(tuple(words))
        self.assertEqual(len(examples), 20)
        self.assertTrue(research)
        self.assertFalse(research - examples)

    def test_examples_write_both_results_before_comparing_them(self) -> None:
        saved = set()
        compared = set()
        for words in shell_lines("examples/README.md"):
            if "--json" in words:
                dest = words[words.index("--json") + 1]
                self.assertNotIn(dest, saved)
                saved.add(dest)
            if words[:2] == ["erasure-audit", "diff"]:
                self.assertTrue(set(words[2:4]) <= saved)
                self.assertIn("--fail-on-regression", words)
                compared.update(words[2:4])
        self.assertEqual(len(saved), 20)
        self.assertEqual(saved, compared)

    def test_package_page_links_work_outside_the_repository(self) -> None:
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('readme = "PYPI.md"', project)
        page = (ROOT / "PYPI.md").read_text(encoding="utf-8")
        links = re.findall(r"\]\(([^)\s]+)\)", page)
        self.assertTrue(links)
        for url in links:
            self.assertTrue(url.startswith("https://"), url)
            if "/blob/main/" in url:
                self.assertTrue((ROOT / url.split("/blob/main/")[1].split("#")[0]).is_file(), url)

    def test_instructions_point_to_local_files(self) -> None:
        for name in (*GUIDES, "BASELINES.md", "CONTRIBUTING.md"):
            doc = ROOT / name
            for href in re.findall(r"\]\(([^)\s]+)\)", doc.read_text(encoding="utf-8")):
                path = href.partition("#")[0]
                if path and "://" not in path:
                    self.assertTrue((doc.parent / path).exists(), f"{name}: {href}")
