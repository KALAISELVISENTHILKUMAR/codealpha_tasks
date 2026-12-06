"""Unit tests for the AST static security scanner."""

import unittest
from pathlib import Path

from audit_demo.scanner import scan_path, scan_source

_REPO_ROOT = Path(__file__).resolve().parent.parent


class ScannerTests(unittest.TestCase):
    def test_flawed_example_triggers_expected_rules(self) -> None:
        result = scan_path(_REPO_ROOT / "examples" / "flawed_app.py.txt")
        self.assertEqual(result.errors, [])
        found_rules = {f.rule_id for f in result.findings}
        self.assertEqual(
            found_rules,
            {"SCR-01", "SCR-02", "SCR-03", "SCR-05", "SCR-06", "SCR-07"},
        )

    def test_secure_app_has_zero_findings(self) -> None:
        result = scan_path(_REPO_ROOT / "audit_demo" / "secure_app.py")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.findings, [])

    def test_detects_sql_fstring_and_ignores_parameterized(self) -> None:
        vulnerable = 'def q(c, u):\n    return c.execute(f"SELECT * FROM users WHERE name = {u}")\n'
        safe = 'def q(c, u):\n    return c.execute("SELECT * FROM users WHERE name = ?", (u,))\n'
        self.assertEqual([f.rule_id for f in scan_source(vulnerable)], ["SCR-01"])
        self.assertEqual(scan_source(safe), [])

    def test_detects_shell_true_and_unsafe_pickle(self) -> None:
        snippet = (
            "import pickle, subprocess\n"
            "def run_cmd(x):\n"
            "    subprocess.run(x, shell=True)\n"
            "def load_obj(b):\n"
            "    return pickle.loads(b)\n"
        )
        findings = scan_source(snippet)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.rule_id == "SCR-07" for f in findings))

    def test_nonexistent_path_reports_error(self) -> None:
        result = scan_path(_REPO_ROOT / "does_not_exist_12345.py")
        self.assertEqual(result.scanned_files, [])
        self.assertEqual(len(result.errors), 1)


if __name__ == "__main__":
    unittest.main()
