"""Behavioral tests for the corrected helpers; flawed source is never imported."""

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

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


class SecureAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, display_name TEXT NOT NULL)"
        )
        self.connection.executemany(
            "INSERT INTO users (display_name) VALUES (?)", (("alice",), ("bob",))
        )

    def tearDown(self) -> None:
        self.connection.close()

    def test_query_uses_bound_value_and_returns_expected_row(self) -> None:
        cursor = find_user_by_name(self.connection.cursor(), "alice")
        self.assertEqual(cursor.fetchone(), (1, "alice"))

    def test_query_treats_unmatched_and_syntax_like_value_as_data(self) -> None:
        for candidate in ("nobody", "' OR '1'='1"):
            with self.subTest(candidate=candidate):
                cursor = find_user_by_name(self.connection.cursor(), candidate)
                self.assertIsNone(cursor.fetchone())
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM users").fetchone(), (2,)
        )

    def test_html_text_is_escaped(self) -> None:
        self.assertEqual(
            render_greeting_html("A&B <visitor>"),
            "<p>Hello, A&amp;B &lt;visitor&gt;</p>",
        )

    def test_token_comparison(self) -> None:
        self.assertTrue(token_matches("fixed-demo-token", "fixed-demo-token"))
        self.assertFalse(token_matches("fixed-demo-token", "different-demo"))
        self.assertFalse(token_matches("fixed-demo-token", None))  # type: ignore[arg-type]

    def test_identifier_validation_accepts_and_rejects(self) -> None:
        self.assertEqual(validate_user_name("A_user-7"), "A_user-7")
        for invalid in ("", "contains space", "too" + "x" * 32):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_user_name(invalid)

    def test_password_hashing_and_verification(self) -> None:
        salt, digest = hash_password("StrongPass!2026")
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(digest), 32)
        self.assertTrue(verify_password("StrongPass!2026", salt, digest))
        self.assertFalse(verify_password("WrongPass!2026", salt, digest))
        self.assertFalse(verify_password("", salt, digest))

    def test_safe_join_path_allows_valid_and_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            resolved = safe_join_path(tmp_dir, "report_01.txt")
            self.assertEqual(resolved, Path(tmp_dir).resolve() / "report_01.txt")
            for bad_name in ("../secret.txt", "..\\secret.txt", ".", "..", "sub/file.txt"):
                with self.subTest(bad_name=bad_name), self.assertRaises(ValueError):
                    safe_join_path(tmp_dir, bad_name)

    def test_parse_safe_literal_allows_data_and_blocks_calls(self) -> None:
        self.assertEqual(parse_safe_literal("{'a': 1, 'b': [2, 3]}"), {"a": 1, "b": [2, 3]})
        with self.assertRaises(ValueError):
            parse_safe_literal("__import__('os').getpid()")

    def test_get_configured_secret_reads_env_and_rejects_missing(self) -> None:
        env_key = "CODEALPHA_TEST_API_SECRET"
        os.environ[env_key] = "runtime-env-value"
        try:
            self.assertEqual(get_configured_secret(env_key), "runtime-env-value")
        finally:
            os.environ.pop(env_key, None)
        with self.assertRaises(RuntimeError):
            get_configured_secret(env_key)


if __name__ == "__main__":
    unittest.main()
