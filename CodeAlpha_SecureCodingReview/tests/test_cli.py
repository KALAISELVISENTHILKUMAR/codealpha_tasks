"""Tests for the CLI entry point, demos, and HTML/JSON report generation."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from audit_demo import cli
from audit_demo.demos import run_defensive_demos
from audit_demo.report_generator import generate_reports
from audit_demo.scanner import scan_path

_REPO_ROOT = Path(__file__).resolve().parent.parent


class CliAndReportingTests(unittest.TestCase):
    def test_all_defensive_demos_pass(self) -> None:
        demos = run_defensive_demos()
        self.assertEqual(len(demos), 7)
        self.assertTrue(all(d.passed for d in demos))

    def test_report_generator_creates_escaped_html_and_valid_json(self) -> None:
        flawed = scan_path(_REPO_ROOT / "examples" / "flawed_app.py.txt")
        secure = scan_path(_REPO_ROOT / "audit_demo" / "secure_app.py")
        demos = run_defensive_demos()
        with tempfile.TemporaryDirectory() as tmp_dir:
            html_path, json_path = generate_reports(
                output_dir=tmp_dir,
                flawed_scan=flawed,
                secure_scan=secure,
                demos=demos,
                test_summary={"tests_run": 10, "was_successful": True},
            )
            self.assertTrue(html_path.exists())
            self.assertTrue(json_path.exists())
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("CodeAlpha Secure Coding Review", html_text)
            self.assertIn("SCR-01", html_text)
            # Ensure markup from demo test_input is escaped, never injected raw
            self.assertNotIn("'<script>alert(1)</script>'", html_text)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["secure_scan"]["total_findings"], 0)

    def test_cli_scan_json_output(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["--json", "scan", "examples"])
        self.assertEqual(code, 0)
        parsed = json.loads(buf.getvalue())
        self.assertGreaterEqual(parsed["total_findings"], 6)

    def test_cli_demo_json_output(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["--json", "demo"])
        self.assertEqual(code, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), 7)

    def test_cli_default_showcase_with_mocked_unittest_runner(self) -> None:
        buf = io.StringIO()
        with (
            patch(
                "audit_demo.cli.run_unit_tests",
                return_value={"tests_run": 12, "was_successful": True},
            ),
            contextlib.redirect_stdout(buf),
        ):
            code = cli.main(["--no-color"])
        self.assertEqual(code, 0)
        output = buf.getvalue()
        self.assertIn("Before Remediation", output)
        self.assertIn("After Remediation", output)
        self.assertIn("HTML Dashboard Report", output)


if __name__ == "__main__":
    unittest.main()
