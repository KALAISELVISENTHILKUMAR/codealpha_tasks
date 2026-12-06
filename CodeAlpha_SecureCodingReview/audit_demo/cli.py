"""Easy-to-run CLI and interactive presenter for the Secure Coding Review project."""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import unittest
import webbrowser
from pathlib import Path
from typing import Any

from audit_demo import __version__
from audit_demo.demos import DemoOutcome, run_defensive_demos
from audit_demo.report_generator import generate_reports
from audit_demo.scanner import Finding, ScanResult, scan_path


def _enable_windows_vt() -> None:
    """Enable Virtual Terminal processing on Windows stdout without spawning a shell."""
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


class _Style:
    """ANSI styling helper with clean fallback when color is disabled or non-TTY."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        if enabled and os.name == "nt":
            _enable_windows_vt()

    def wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self.wrap("1", text)

    def cyan(self, text: str) -> str:
        return self.wrap("96", text)

    def green(self, text: str) -> str:
        return self.wrap("92", text)

    def yellow(self, text: str) -> str:
        return self.wrap("93", text)

    def red(self, text: str) -> str:
        return self.wrap("91", text)

    def dim(self, text: str) -> str:
        return self.wrap("90", text)

    def severity(self, sev: str) -> str:
        upper = sev.upper()
        if upper == "HIGH":
            return self.red(f"[{upper}]")
        if upper == "MEDIUM":
            return self.yellow(f"[{upper}]")
        return self.cyan(f"[{upper}]")


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _print_banner(style: _Style) -> None:
    line = "=" * 72
    print(style.cyan(line))
    print(
        style.bold(
            f"  CodeAlpha Secure Coding Review v{__version__} — AST Audit & Verification"
        )
    )
    print(style.dim("  Zero-dependency Python security scanner, remediation suite & dashboard"))
    print(style.cyan(line))


def _print_scan_result(title: str, result: ScanResult, style: _Style) -> None:
    print()
    print(style.bold(f"[*] {title}"))
    print(
        f"    Files scanned: {len(result.scanned_files)} | "
        f"Findings: {len(result.findings)} "
        f"(HIGH={result.summary_by_severity['HIGH']}, "
        f"MEDIUM={result.summary_by_severity['MEDIUM']}, "
        f"LOW={result.summary_by_severity['LOW']})"
    )
    if result.errors:
        for err in result.errors:
            print(style.red(f"    [ERROR] {err}"))
    if not result.findings:
        print(style.green("    [CLEAN] 0 security findings detected."))
        return

    for idx, finding in enumerate(result.findings, start=1):
        _print_finding(idx, finding, style)


def _print_finding(index: int, finding: Finding, style: _Style) -> None:
    rel_name = Path(finding.file_path).name
    print(
        f"    {index}. {style.severity(finding.severity)} "
        f"{style.bold(finding.rule_id)} ({finding.cwe} | {finding.owasp})"
    )
    print(f"       {finding.title} at {rel_name}:{finding.line}")
    if finding.snippet:
        print(style.dim(f"       Code: {finding.snippet}"))
    print(style.green(f"       Fix : {finding.remediation}"))


def _print_demos(demos: list[DemoOutcome], style: _Style) -> None:
    print()
    print(style.bold("[*] Live Defensive Behavior Verification (In-Memory & Safe)"))
    for demo in demos:
        badge = style.green("[PASS]") if demo.passed else style.red("[FAIL]")
        print(f"    {badge} {style.bold(demo.rule_id)} ({demo.cwe}) — {demo.title}")
        print(f"           Input   : {demo.test_input}")
        print(f"           Observed: {demo.observed_output}")


def run_unit_tests(repo_root: Path, verbosity: int = 1) -> dict[str, Any]:
    """Discover and run unit tests under tests/ using Python unittest."""
    root_str = str(repo_root)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    tests_dir = repo_root / "tests"
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(tests_dir))
    stream = io.StringIO() if verbosity == 0 else sys.stdout
    runner = unittest.TextTestRunner(stream=stream, verbosity=verbosity)
    result = runner.run(suite)
    return {
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "was_successful": result.wasSuccessful(),
    }


def _run_full_showcase(
    repo_root: Path,
    style: _Style,
    *,
    open_browser: bool = False,
    json_only: bool = False,
) -> int:
    flawed_target = repo_root / "examples" / "flawed_app.py.txt"
    secure_target = repo_root / "audit_demo" / "secure_app.py"
    reports_dir = repo_root / "reports"

    flawed_scan = scan_path(flawed_target)
    secure_scan = scan_path(secure_target)
    demos = run_defensive_demos()

    if json_only:
        test_summary = run_unit_tests(repo_root, verbosity=0)
        html_path, json_path = generate_reports(
            output_dir=reports_dir,
            flawed_scan=flawed_scan,
            secure_scan=secure_scan,
            demos=demos,
            test_summary=test_summary,
        )
        print(
            json.dumps(
                {
                    "flawed_scan": flawed_scan.to_dict(),
                    "secure_scan": secure_scan.to_dict(),
                    "demos": [d.to_dict() for d in demos],
                    "tests": test_summary,
                    "reports": {"html": str(html_path), "json": str(json_path)},
                },
                indent=2,
            )
        )
        return 0 if test_summary["was_successful"] and all(d.passed for d in demos) else 1

    _print_banner(style)
    _print_scan_result("Before Remediation: Scanning examples/flawed_app.py.txt", flawed_scan, style)
    _print_scan_result("After Remediation : Scanning audit_demo/secure_app.py", secure_scan, style)
    _print_demos(demos, style)

    print()
    print(style.bold("[*] Running Automated Unit Test Suite"))
    test_summary = run_unit_tests(repo_root, verbosity=2)

    html_path, json_path = generate_reports(
        output_dir=reports_dir,
        flawed_scan=flawed_scan,
        secure_scan=secure_scan,
        demos=demos,
        test_summary=test_summary,
    )

    print()
    print(style.cyan("-" * 72))
    print(style.bold("  Summary & Generated Artifacts"))
    print(f"    Flawed sample findings : {len(flawed_scan.findings)}")
    print(f"    Secure module findings : {len(secure_scan.findings)}")
    print(
        f"    Defensive demos passed : {sum(1 for d in demos if d.passed)}/{len(demos)}"
    )
    print(
        f"    Unit tests             : {test_summary['tests_run']} run, "
        f"{'ALL PASSED' if test_summary['was_successful'] else 'FAILED'}"
    )
    print(f"    HTML Dashboard Report  : {html_path}")
    print(f"    JSON Audit Output      : {json_path}")
    print(style.cyan("-" * 72))

    if open_browser:
        webbrowser.open(html_path.resolve().as_uri())

    all_ok = test_summary["was_successful"] and all(d.passed for d in demos)
    return 0 if all_ok else 1


def _run_interactive_menu(repo_root: Path, style: _Style) -> int:
    _print_banner(style)
    while True:
        print()
        print(style.bold("Choose an action:"))
        print("  [1] Run Full Showcase (Scan + Demos + Tests + HTML Report)")
        print("  [2] Scan a Custom Python File or Folder")
        print("  [3] Run Live Defensive Behavior Demos Only")
        print("  [4] Run Unit Test Suite Only")
        print("  [5] Generate & Open HTML Audit Report")
        print("  [0] Exit")
        choice = input("\nEnter choice (0-5): ").strip()

        if choice == "1":
            _run_full_showcase(repo_root, style)
        elif choice == "2":
            target_str = input("Enter file or folder path (default: examples): ").strip()
            target = Path(target_str) if target_str else (repo_root / "examples")
            res = scan_path(target)
            _print_scan_result(f"Custom Scan: {target}", res, style)
        elif choice == "3":
            _print_demos(run_defensive_demos(), style)
        elif choice == "4":
            run_unit_tests(repo_root, verbosity=2)
        elif choice == "5":
            flawed_scan = scan_path(repo_root / "examples" / "flawed_app.py.txt")
            secure_scan = scan_path(repo_root / "audit_demo" / "secure_app.py")
            demos = run_defensive_demos()
            html_path, json_path = generate_reports(
                output_dir=repo_root / "reports",
                flawed_scan=flawed_scan,
                secure_scan=secure_scan,
                demos=demos,
            )
            print(style.green(f"Generated: {html_path}"))
            print(style.green(f"Generated: {json_path}"))
            webbrowser.open(html_path.resolve().as_uri())
        elif choice == "0":
            print("Goodbye!")
            return 0
        else:
            print(style.yellow("Invalid choice. Please enter a number between 0 and 5."))


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="run.py",
        description=(
            "CodeAlpha Secure Coding Review — Run AST static analysis, safe defensive "
            "demos, unit tests, and HTML/JSON audit reports with one easy command."
        ),
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color formatting in terminal output.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON output (supported on default showcase and 'scan').",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Open the generated HTML dashboard report in your default browser.",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Launch an interactive menu for college viva/demo presentations.",
    )

    subparsers = parser.add_subparsers(dest="command")

    scan_cmd = subparsers.add_parser(
        "scan", help="Run AST static security scanner on a file or directory."
    )
    scan_cmd.add_argument(
        "target",
        nargs="?",
        default="examples",
        help="Path to a Python file (.py / .py.txt) or folder (default: examples).",
    )

    subparsers.add_parser("demo", help="Run safe in-memory defensive demos.")
    subparsers.add_parser("test", help="Run the full unittest verification suite.")
    subparsers.add_parser("report", help="Generate HTML and JSON audit reports.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    use_color = (not args.no_color) and (not args.json) and sys.stdout.isatty()
    style = _Style(enabled=use_color)
    repo_root = _repo_root()

    if args.interactive:
        return _run_interactive_menu(repo_root, style)

    if args.command is None:
        return _run_full_showcase(
            repo_root,
            style,
            open_browser=args.open,
            json_only=args.json,
        )

    if args.command == "scan":
        target = Path(args.target)
        if not target.is_absolute() and not target.exists():
            candidate = repo_root / target
            if candidate.exists():
                target = candidate
        result = scan_path(target)
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            _print_banner(style)
            _print_scan_result(f"Static Scan Target: {target}", result, style)
        return 1 if result.errors else 0

    if args.command == "demo":
        demos = run_defensive_demos()
        if args.json:
            print(json.dumps([d.to_dict() for d in demos], indent=2))
        else:
            _print_banner(style)
            _print_demos(demos, style)
        return 0 if all(d.passed for d in demos) else 1

    if args.command == "test":
        if not args.json:
            _print_banner(style)
            print()
        summary = run_unit_tests(repo_root, verbosity=0 if args.json else 2)
        if args.json:
            print(json.dumps(summary, indent=2))
        return 0 if summary["was_successful"] else 1

    if args.command == "report":
        flawed_scan = scan_path(repo_root / "examples" / "flawed_app.py.txt")
        secure_scan = scan_path(repo_root / "audit_demo" / "secure_app.py")
        demos = run_defensive_demos()
        html_path, json_path = generate_reports(
            output_dir=repo_root / "reports",
            flawed_scan=flawed_scan,
            secure_scan=secure_scan,
            demos=demos,
        )
        if args.json:
            print(json.dumps({"html": str(html_path), "json": str(json_path)}, indent=2))
        else:
            _print_banner(style)
            print(style.green(f"\n[OK] HTML Dashboard : {html_path}"))
            print(style.green(f"[OK] JSON Report    : {json_path}"))
        if args.open:
            webbrowser.open(html_path.resolve().as_uri())
        return 0

    parser.print_help()
    return 2
