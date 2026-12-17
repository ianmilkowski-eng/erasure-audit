# SPDX-License-Identifier: MIT
"""Command-line interface for erasure-audit."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
import tempfile
import unicodedata
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from erasure_audit.diff import diff_receipts, render_diff_markdown, write_diff_markdown
from erasure_audit.http_target import HttpGenericTarget
from erasure_audit.reporters import (
    append_github_summary,
    render_ascii_report,
    verify_run_file,
    write_json_receipt,
    write_junit_xml,
    write_markdown_report,
    write_sarif_report,
)
from erasure_audit.runner import TOOL_VERSION, _track_report_inputs, compute_run_sha256, run_audit
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget
from erasure_audit.storage import normalize_storage_paths
from erasure_audit.target import TargetOrFactory, load_python_target


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="erasure-audit",
        description="Zero-dependency Python SDK and CI regression gate for catching ghost data after DELETE and UPDATE in RAG, vector DB, FTS, and cache pipelines.",
    )
    parser.add_argument("--version", action="version", version=f"erasure-audit {TOOL_VERSION}")

    sub = parser.add_subparsers(dest="command")

    # `run`
    run_p = sub.add_parser("run", help="Run deletion & update erasure audit against a Python or HTTP target.")
    run_p.add_argument(
        "--target",
        required=True,
        help="Target spec: `python:./path/to/file.py:TargetClass`, `python:pkg.mod:TargetClass`, or `http-generic`.",
    )
    run_p.add_argument("--url", default=None, help="Base URL for `--target http-generic`.")
    run_p.add_argument(
        "--allow-private-net",
        action="store_true",
        help="Allow RFC1918 / Tailscale (100.64/10) / IPv6 ULA targets in addition to loopback (link-local 169.254/16 & public IPs always blocked).",
    )
    run_p.add_argument(
        "--auth-env",
        default=None,
        help="Environment variable name holding a Bearer token for `--target http-generic` (redacted from all outputs).",
    )
    run_p.add_argument(
        "--http-overwrite",
        action="store_true",
        help="Enable POST /overwrite on `--target http-generic` to include UPDATE scenarios.",
    )
    run_p.add_argument(
        "--allow-no-reset",
        action="store_true",
        help="Allow `--target http-generic` to continue with a warning if POST /reset returns 404 (not recommended unless target resets externally).",
    )
    run_p.add_argument(
        "--http-namespace-mode",
        nargs="?",
        const="both",
        default=None,
        choices=["both", "body", "header"],
        help="Isolate `--target http-generic` arms using unique synthetic namespaces instead of POST /reset (default when passed: `both` JSON field + X-Erasure-Audit-Namespace header).",
    )
    run_p.add_argument(
        "--namespace-prefix",
        default=None,
        help="Short lowercase prefix (1-16 chars) for synthetic namespace IDs (default: `ea`; requires a namespace-capable target).",
    )
    run_p.add_argument(
        "--skip-namespace-preflight",
        action="store_true",
        help="Skip the preflight 2-namespace isolation canary check (not recommended; emits warning).",
    )
    run_p.add_argument("--timeout", type=float, default=30.0, help="HTTP timeout in seconds (default: 30).")
    run_p.add_argument(
        "--controls",
        choices=["full", "sampled"],
        default="full",
        help="Control-triangle execution mode: `full` (all scenarios, default) or `sampled` (k=3 stratified).",
    )
    run_p.add_argument(
        "--warm-cache",
        action="store_true",
        help="Also run an isolated S5 warm-cache session (query before mutation, replay after).",
    )
    run_p.add_argument(
        "--resurrection",
        action="store_true",
        help="Also run isolated post-delete resurrection checks (benign follow-up write + deleted-key reuse).",
    )
    run_p.add_argument(
        "--storage-path",
        action="append",
        default=None,
        help="Repeatable local file or directory path to scan read-only for leftover Tier-A canary bytes (enables storage/WAL check).",
    )
    st_grp = run_p.add_mutually_exclusive_group()
    st_grp.add_argument(
        "--check-storage",
        dest="check_storage",
        action="store_true",
        default=None,
        help="Require read-only on-disk/WAL byte scanning (via --storage-path or Target.storage_paths()).",
    )
    st_grp.add_argument(
        "--no-check-storage",
        dest="check_storage",
        action="store_false",
        help="Disable on-disk/WAL byte scanning even if Target implements storage_paths().",
    )
    run_p.add_argument("--scenarios", default=None, help="Path to a custom synthetic scenario JSON file.")
    run_p.add_argument("--limit", type=int, default=None, help="Optional cap on number of scenarios to run.")
    run_p.add_argument("--out", default=None, help="Write Stakeholder Markdown Audit Report to this path.")
    run_p.add_argument("--json", dest="json_out", default=None, help="Write JSON run artifact to this path.")
    run_p.add_argument("--junit", default=None, help="Write JUnit XML report to this path.")
    run_p.add_argument("--sarif", default=None, help="Write SARIF 2.1.0 JSON report to this path (for GitHub Code Scanning / GRC tools).")
    run_p.add_argument(
        "--sarif-uri",
        default=None,
        help="Optional repo-relative file path to attach to SARIF findings (useful for HTTP targets).",
    )
    run_p.add_argument(
        "--github-summary",
        action="store_true",
        help="Append Stakeholder Markdown summary to $GITHUB_STEP_SUMMARY.",
    )
    run_p.add_argument(
        "--fail-on-leak",
        action="store_true",
        help="Return non-zero exit code when verdict is not PASS (1=FAIL, 2=INVALID).",
    )
    run_p.add_argument("--verbose", action="store_true", help="Print truncated context snippets around leaked synthetic markers.")

    # `diff`
    diff_p = sub.add_parser("diff", help="Verify run_sha256 and compare Before vs. After JSON run artifacts.")
    diff_p.add_argument("before", help="Path to Before JSON run file.")
    diff_p.add_argument("after", help="Path to After JSON run file.")
    diff_p.add_argument("--out", default=None, help="Write Before/After Markdown diff to this path.")
    diff_p.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 1 if any scenario regressed or utility dropped significantly.",
    )

    # `self-test`
    st_p = sub.add_parser(
        "self-test",
        help="Run <1s zero-dependency stdlib SQLite FTS5 internal harness sanity check.",
    )
    st_p.add_argument("--verbose", action="store_true", help="Print verbose self-test output.")

    # `verify-run`
    vr_p = sub.add_parser("verify-run", help="Verify the `run_sha256` fingerprint of a saved JSON run file.")
    vr_p.add_argument("run_path", help="Path to JSON run artifact produced by `erasure-audit run --json`.")

    return parser


def _resolve_target(args: argparse.Namespace) -> TargetOrFactory:
    if args.target == "http-generic":
        if not args.url:
            raise ValueError("--url is required when using --target http-generic.")
        return HttpGenericTarget(
            base_url=args.url,
            allow_private_net=args.allow_private_net,
            auth_env=args.auth_env,
            enable_overwrite=args.http_overwrite,
            allow_missing_reset=args.allow_no_reset,
            namespace_mode=args.http_namespace_mode or False,
            timeout_s=args.timeout,
        )
    if args.target.startswith("python:") or ":" in args.target:
        return load_python_target(args.target)
    raise ValueError(
        f"Unsupported --target {args.target!r}; use 'python:./file.py:TargetClass' or 'http-generic'."
    )


def _same_location(left: Path, right: Path) -> bool:
    """Compare resolved paths, including two names that don't exist yet."""
    if left == right:
        return True
    if left.exists() or right.exists():
        return left.exists() and right.exists() and left.samefile(right)

    # Only probe plausible aliases. Filesystems differ even on the same Mac.
    if unicodedata.normalize("NFD", left.name).casefold() != unicodedata.normalize("NFD", right.name).casefold():
        return False
    if not _same_location(left.parent, right.parent):
        return False
    if left.name == right.name:
        return True
    # Use private scratch space on the destination volume. Never create either
    # requested report (or a SQLite companion file) to check for aliases.
    parent = next(p for p in left.parents if p.is_dir())
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        (Path(scratch) / left.name).touch(exist_ok=False)
        return (Path(scratch) / right.name).exists()


def _check_report_paths(inputs: List[Tuple[str, Path]], outputs: Dict[str, Optional[str]]) -> None:
    """Catch aliases, including hard links, before writing any of the reports."""
    protected = [(label, path.expanduser().resolve()) for label, path in inputs]
    for flag, raw in outputs.items():
        if not raw:
            continue
        dest = Path(raw).expanduser().resolve()
        if any(p.exists() and not p.is_dir() for p in dest.parents):
            raise ValueError(f"{flag} needs a directory for its parent. Check {raw!r}.")
        for label, path in protected:
            if _same_location(dest, path):
                raise ValueError(f"{flag} would overwrite {label}. Choose a different output file.")
            if any(_same_location(path, parent) for parent in dest.parents):
                raise ValueError(f"{flag} cannot write inside {label}. Choose a different output file.")
            if label in outputs and any(_same_location(dest, parent) for parent in path.parents):
                raise ValueError(f"{flag} would block the directory needed for {label}.")
        if dest.exists() and not dest.is_file():
            raise ValueError(f"{flag} needs a regular file path. Check {raw!r}.")
        if dest.exists() and dest.stat().st_nlink > 1:
            # A link outside a storage directory could still change a file inside it.
            raise ValueError(f"{flag} would overwrite a file with multiple hard links. Choose a new file.")
        protected.append((flag, dest))


def _check_run_paths(args: argparse.Namespace, target_paths: Iterable[Path] = ()) -> bool:
    outputs = {"--out": args.out, "--json": args.json_out, "--junit": args.junit, "--sarif": args.sarif}
    if args.github_summary:
        outputs["--github-summary"] = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not any(outputs.values()):
        return False
    default_suite = Path(__file__).with_name("data") / "core_10_synthetic.json"
    inputs = [("--scenarios", Path(args.scenarios) if args.scenarios else default_suite)]
    if args.target != "http-generic":
        source = args.target.removeprefix("python:").rsplit(":", 1)[0].strip()
        path = Path(source).expanduser()
        if path.is_file():
            inputs.append(("--target", path))
        elif module_file := getattr(sys.modules.get(source), "__file__", None):
            inputs.append(("--target", Path(module_file)))
    for label, paths in (
        ("--storage-path", normalize_storage_paths(args.storage_path)),
        ("Target.storage_paths()", target_paths),
    ):
        for path in paths:
            inputs.append((label, path))
            if not path.is_dir():
                base = str(path.resolve())
                inputs.extend((label, Path(base + suffix)) for suffix in ("-wal", "-shm", "-journal"))
    _check_report_paths(inputs, outputs)
    return True


def _cmd_run(args: argparse.Namespace, raw_argv: Optional[List[str]]) -> int:
    target = _resolve_target(args)
    target_paths: Set[Path] = set()

    def protect_storage(paths: List[Path]) -> None:
        # A target can remove a temporary link in close(). Check it while
        # both names still exist, then keep the resolved names for later.
        current = {path.resolve() for path in paths}
        _check_run_paths(args, current)
        target_paths.update(current)

    writing_reports = _check_run_paths(args)
    with _track_report_inputs(protect_storage if writing_reports else None):
        report = run_audit(
            target,
            scenarios_path=args.scenarios,
            limit=args.limit,
            controls=args.controls,
            warm_cache=args.warm_cache,
            resurrection=args.resurrection,
            namespace_prefix=args.namespace_prefix,
            verify_namespace_isolation=not args.skip_namespace_preflight,
            storage_paths=args.storage_path,
            check_storage=args.check_storage,
        )
    # Recheck the entire set before writing any report. The audit may have
    # created new files, changed links, or supplied additional storage paths.
    _check_run_paths(args, target_paths)

    print(render_ascii_report(report, verbose=args.verbose))

    rerun_cmd = None
    if raw_argv is not None:
        # Match parsed values, including abbreviated flags and --flag=value.
        # A shared report should not reveal a local storage or home directory.
        storage = set(args.storage_path or ())
        safe_argv: List[str] = []
        for tok in raw_argv:
            flag, sep, value = tok.partition("=") if tok.startswith("--") else ("", "", tok)
            if not sep:
                flag, value = "", tok
            if value in storage:
                value = "<storage-path>"
            else:
                path = value.removeprefix("python:")
                if path.startswith(("/", "~")) or PureWindowsPath(path).anchor:
                    value = "<local-path>"
            safe_argv.append(flag + sep + value)
        rerun_cmd = "erasure-audit " + " ".join(shlex.quote(a) for a in safe_argv)

    if args.out:
        out_p = write_markdown_report(report, args.out, rerun_command=rerun_cmd)
        print(f"\nWrote Stakeholder Markdown report: {out_p}")
    if args.json_out:
        json_p = write_json_receipt(report, args.json_out)
        print(f"Wrote JSON run artifact          : {json_p}")
    if args.junit:
        junit_p = write_junit_xml(report, args.junit)
        print(f"Wrote JUnit XML report           : {junit_p}")
    if args.sarif:
        sarif_p = write_sarif_report(report, args.sarif, artifact_uri=args.sarif_uri)
        print(f"Wrote SARIF 2.1.0 report         : {sarif_p}")
    if args.github_summary:
        gh_p = append_github_summary(report)
        if gh_p is not None:
            print(f"Appended GitHub Step Summary     : {gh_p}")

    return report.exit_code if args.fail_on_leak else 0


def _verified_receipt(path: str) -> Dict[str, Any]:
    """Verify the same data that diff_receipts will compare."""
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"Invalid JSON in {path!r}: {exc}") from exc
    if not isinstance(data, dict) or data.get("run_sha256") != compute_run_sha256(data):
        raise ValueError(f"{path!r} has a missing or mismatched run_sha256. Check it with verify-run.")
    if not data.get("verdict") or not isinstance(data.get("scenarios"), list) or not data["scenarios"]:
        raise ValueError(f"{path!r} is missing a verdict or scenario results.")
    return data


def _cmd_diff(args: argparse.Namespace) -> int:
    _check_report_paths([("before", Path(args.before)), ("after", Path(args.after))], {"--out": args.out})
    summary = diff_receipts(_verified_receipt(args.before), _verified_receipt(args.after))

    md = render_diff_markdown(summary)
    print(md)
    if args.out:
        out_p = write_diff_markdown(summary, args.out)
        print(f"Wrote Diff Markdown: {out_p}")
    if args.fail_on_regression and summary.has_regression:
        return 1
    return 0


def _cmd_self_test(args: argparse.Namespace) -> int:
    print("Running erasure-audit internal harness self-test (stdlib sqlite3 + FTS5, 0 external deps)...")
    leaky = run_audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False))
    clean = run_audit(lambda: SqliteFts5SelfTestTarget(with_triggers=True), resurrection=True)

    print("\n--- Step 1: Broken SQLite FTS5 sync (missing AFTER DELETE / AFTER UPDATE triggers -> expects FAIL: LEAK) ---")
    print(render_ascii_report(leaky, verbose=args.verbose))
    print("\n--- Step 2: Synced SQLite FTS5 triggers + post-delete resurrection (expects PASS, sham=100%, utility=100%) ---")
    print(render_ascii_report(clean, verbose=args.verbose))

    ok = (
        leaky.verdict == "FAIL: LEAK"
        and leaky.delete_leaks > 0
        and leaky.update_leaks > 0
        and clean.verdict == "PASS"
        and clean.resurrection_leaks == 0
        and clean.resurrection_followup_verified_count == clean.resurrection_executed
        and clean.sham_detect_rate == 1.0
        and clean.surviving_recall_baseline == 1.0
        and clean.surviving_recall_del == 1.0
    )
    if ok:
        print("\nSELF-TEST PASSED: harness detected leaky FTS5 and passed clean FTS5 + resurrection (sham=100%, utility=100%).")
        return 0
    print("\nSELF-TEST FAILED: unexpected control or verdict metrics.", file=sys.stderr)
    return 1


def _cmd_verify_run(run_path: str) -> int:
    try:
        ok, recorded, computed = verify_run_file(run_path)
    except Exception as exc:
        print(f"ERROR verifying {run_path!r}: {exc}", file=sys.stderr)
        return 2
    if ok:
        print(f"PASS: run_sha256 verified ({computed})")
        return 0
    print(f"FAIL: run_sha256 mismatch!\n  recorded: {recorded}\n  computed: {computed}", file=sys.stderr)
    return 1


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    try:
        if args.command == "run":
            return _cmd_run(args, raw_argv)
        if args.command == "diff":
            return _cmd_diff(args)
        if args.command == "self-test":
            return _cmd_self_test(args)
        if args.command == "verify-run":
            return _cmd_verify_run(args.run_path)
    except Exception as exc:
        # User-supplied Python targets can raise their own exception types.
        print(f"ERROR ({args.command}): {str(exc) or type(exc).__name__}", file=sys.stderr)
        return 2

    parser.print_help()
    return 0
