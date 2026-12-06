"""Safe, in-memory defensive verification demos for the secure coding helpers."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from dataclasses import asdict, dataclass
from typing import Any

from audit_demo.secure_app import (
    find_user_by_name,
    get_configured_secret,
    hash_password,
    parse_safe_literal,
    render_greeting_html,
    safe_join_path,
    token_matches,
    validate_user_name,
    verify_password,
)


@dataclass(frozen=True)
class DemoOutcome:
    """Structured result of a single defensive verification demo."""

    rule_id: str
    cwe: str
    title: str
    vulnerable_pattern: str
    secure_function: str
    test_input: str
    observed_output: str
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary."""
        return asdict(self)


def run_defensive_demos() -> list[DemoOutcome]:
    """Execute all safe defensive behavior demonstrations in-memory."""
    outcomes: list[DemoOutcome] = []

    # SCR-01: Parameterized SQLite lookup
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, display_name TEXT NOT NULL)"
        )
        conn.executemany(
            "INSERT INTO users (display_name) VALUES (?)", (("alice",), ("bob",))
        )
        normal_row = find_user_by_name(conn.cursor(), "alice").fetchone()
        sqli_like_input = "' OR '1'='1"
        blocked_row = find_user_by_name(conn.cursor(), sqli_like_input).fetchone()
        row_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        passed_sql = normal_row == (1, "alice") and blocked_row is None and row_count == 2
        outcomes.append(
            DemoOutcome(
                rule_id="SCR-01",
                cwe="CWE-89",
                title="Parameterized SQL Query",
                vulnerable_pattern="\"SELECT ... WHERE display_name = '%s'\" % supplied_name",
                secure_function="find_user_by_name(cursor, name)",
                test_input=f"'alice' & {sqli_like_input!r}",
                observed_output=(
                    f"alice -> {normal_row}; injection-like string -> {blocked_row}; "
                    f"rows intact = {row_count}"
                ),
                passed=passed_sql,
            )
        )
    finally:
        conn.close()

    # SCR-02: Context-aware HTML escaping
    markup_input = "<script>alert(1)</script>"
    rendered = render_greeting_html(markup_input)
    passed_xss = "&lt;script&gt;" in rendered and "<script>" not in rendered
    outcomes.append(
        DemoOutcome(
            rule_id="SCR-02",
            cwe="CWE-79",
            title="HTML Text-Context Escaping",
            vulnerable_pattern='"<p>Hello, " + supplied_name + "</p>"',
            secure_function="render_greeting_html(name)",
            test_input=repr(markup_input),
            observed_output=rendered,
            passed=passed_xss,
        )
    )

    # SCR-03: Constant-time token comparison
    match_ok = token_matches("demo-token-2026", "demo-token-2026")
    mismatch_ok = not token_matches("demo-token-2026", "demo-token-0000")
    outcomes.append(
        DemoOutcome(
            rule_id="SCR-03",
            cwe="CWE-208",
            title="Constant-Time Token Comparison",
            vulnerable_pattern="expected_token == supplied_token",
            secure_function="token_matches(expected, supplied)",
            test_input="matching vs mismatched token",
            observed_output=f"match={match_ok}, mismatch_rejected={mismatch_ok}",
            passed=match_ok and mismatch_ok,
        )
    )

    # SCR-04: Strict allowlist boundary validation
    accepted = validate_user_name("student_01")
    rejected_invalid = False
    try:
        validate_user_name("bad user!")
    except ValueError:
        rejected_invalid = True
    outcomes.append(
        DemoOutcome(
            rule_id="SCR-04",
            cwe="CWE-20",
            title="Allowlist Input Validation",
            vulnerable_pattern="Accept raw string with no length or character contract",
            secure_function="validate_user_name(value)",
            test_input="'student_01' vs 'bad user!'",
            observed_output=f"accepted={accepted!r}, invalid_rejected={rejected_invalid}",
            passed=(accepted == "student_01" and rejected_invalid),
        )
    )

    # SCR-05: PBKDF2-HMAC-SHA256 hashing & environment secret loading
    salt, digest = hash_password("CollegeProject#2026")
    verified_true = verify_password("CollegeProject#2026", salt, digest)
    verified_false = not verify_password("WrongPassword", salt, digest)
    missing_secret_blocked = False
    missing_env_name = "CODEALPHA_UNSET_SECRET_CHECK"
    os.environ.pop(missing_env_name, None)
    try:
        get_configured_secret(missing_env_name)
    except RuntimeError:
        missing_secret_blocked = True
    outcomes.append(
        DemoOutcome(
            rule_id="SCR-05",
            cwe="CWE-916 / CWE-798",
            title="PBKDF2 Password Hashing & Env Secrets",
            vulnerable_pattern="hashlib.md5(...) & hardcoded API_SECRET_TOKEN",
            secure_function="hash_password / verify_password / get_configured_secret",
            test_input="salted PBKDF2-HMAC-SHA256 + unset env check",
            observed_output=(
                f"salt={len(salt)}B, verified={verified_true}, "
                f"wrong_rejected={verified_false}, missing_env_rejected={missing_secret_blocked}"
            ),
            passed=(verified_true and verified_false and missing_secret_blocked),
        )
    )

    # SCR-06: Path traversal protection
    with tempfile.TemporaryDirectory() as tmp_dir:
        safe_target = safe_join_path(tmp_dir, "notes.txt")
        traversal_blocked = False
        try:
            safe_join_path(tmp_dir, "../../etc/passwd")
        except ValueError:
            traversal_blocked = True
        outcomes.append(
            DemoOutcome(
                rule_id="SCR-06",
                cwe="CWE-22",
                title="Canonical Path Traversal Guard",
                vulnerable_pattern='open(base_dir + "/" + filename)',
                secure_function="safe_join_path(base_dir, filename)",
                test_input="'notes.txt' vs '../../etc/passwd'",
                observed_output=(
                    f"safe_name={safe_target.name!r}, traversal_blocked={traversal_blocked}"
                ),
                passed=(safe_target.name == "notes.txt" and traversal_blocked),
            )
        )

    # SCR-07: Safe literal evaluation vs eval()
    parsed = parse_safe_literal("{'role': 'viewer', 'retries': 3}")
    code_exec_blocked = False
    try:
        parse_safe_literal("__import__('os').system('echo blocked')")
    except ValueError:
        code_exec_blocked = True
    outcomes.append(
        DemoOutcome(
            rule_id="SCR-07",
            cwe="CWE-94",
            title="Safe Literal Parsing (No eval)",
            vulnerable_pattern="eval(raw_expr)",
            secure_function="parse_safe_literal(expression)",
            test_input="dict literal vs call expression",
            observed_output=f"parsed={parsed}, call_expr_blocked={code_exec_blocked}",
            passed=(parsed == {"role": "viewer", "retries": 3} and code_exec_blocked),
        )
    )

    return outcomes
