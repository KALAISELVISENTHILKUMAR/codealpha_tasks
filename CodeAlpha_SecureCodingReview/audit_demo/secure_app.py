"""Safe, educational examples for secure input, output, crypto, and path handling.

These helpers illustrate focused defensive coding practices using only the
Python standard library. They are teaching examples, not a full framework.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import secrets
from html import escape
from pathlib import Path
from typing import Any, Protocol


class CursorLike(Protocol):
    """Minimal DB-API cursor surface required by :func:`find_user_by_name`."""

    def execute(self, operation: str, parameters: tuple[str, ...]) -> Any:
        """Execute a statement with a separate parameter sequence."""
        ...


_USER_NAME_RE = re.compile(r"\A[A-Za-z0-9_-]{1,32}\Z", re.ASCII)
_SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z", re.ASCII)
_PBKDF2_ITERATIONS = 200_000


def find_user_by_name(cursor: CursorLike, name: str) -> Any:
    """Look up a name using a constant query and a separately bound value (CWE-89)."""
    if not isinstance(name, str):
        raise TypeError("name must be a string")
    return cursor.execute(
        "SELECT id, display_name FROM users WHERE display_name = ?",
        (name,),
    )


def validate_user_name(value: str) -> str:
    """Return an allowed simple identifier or reject it at the boundary (CWE-20)."""
    if not isinstance(value, str) or _USER_NAME_RE.fullmatch(value) is None:
        raise ValueError("name must be 1-32 ASCII letters, digits, '_' or '-'")
    return value


def render_greeting_html(name: str) -> str:
    """Render a greeting with HTML text-context escaping (CWE-79)."""
    if not isinstance(name, str):
        raise TypeError("name must be a string")
    return f"<p>Hello, {escape(name, quote=True)}</p>"


def token_matches(expected: str, supplied: str) -> bool:
    """Compare same-type token strings using a constant-time primitive (CWE-208)."""
    if not isinstance(expected, str) or not isinstance(supplied, str):
        return False
    return secrets.compare_digest(expected, supplied)


def hash_password(
    password: str,
    salt: bytes | None = None,
    iterations: int = _PBKDF2_ITERATIONS,
) -> tuple[bytes, bytes]:
    """Derive a salted PBKDF2-HMAC-SHA256 digest for password storage (CWE-916)."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if iterations < 100_000:
        raise ValueError("iterations must be at least 100,000")
    chosen_salt = secrets.token_bytes(16) if salt is None else salt
    if not isinstance(chosen_salt, bytes) or len(chosen_salt) < 16:
        raise ValueError("salt must be at least 16 bytes")
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        chosen_salt,
        iterations,
    )
    return chosen_salt, digest


def verify_password(
    password: str,
    salt: bytes,
    expected_hash: bytes,
    iterations: int = _PBKDF2_ITERATIONS,
) -> bool:
    """Verify a password against a stored PBKDF2-HMAC-SHA256 digest in constant time."""
    if not isinstance(password, str) or not password:
        return False
    if not isinstance(salt, bytes) or not isinstance(expected_hash, bytes):
        return False
    _, candidate = hash_password(password, salt=salt, iterations=iterations)
    return secrets.compare_digest(candidate, expected_hash)


def safe_join_path(base_dir: Path | str, untrusted_filename: str) -> Path:
    """Resolve a filename safely within base_dir to block path traversal (CWE-22)."""
    if not isinstance(untrusted_filename, str):
        raise TypeError("filename must be a string")
    if (
        _SAFE_FILENAME_RE.fullmatch(untrusted_filename) is None
        or untrusted_filename in {".", ".."}
        or ".." in untrusted_filename
    ):
        raise ValueError("filename contains disallowed characters or traversal segments")
    base_path = Path(base_dir).resolve()
    candidate = (base_path / untrusted_filename).resolve()
    if not candidate.is_relative_to(base_path) or candidate == base_path:
        raise ValueError("resolved path escapes base directory")
    return candidate


def parse_safe_literal(expression: str) -> Any:
    """Parse basic Python literals without executing arbitrary code (CWE-94)."""
    if not isinstance(expression, str):
        raise TypeError("expression must be a string")
    return ast.literal_eval(expression)


def get_configured_secret(env_var: str = "APP_API_SECRET") -> str:
    """Load a required secret from environment configuration rather than source (CWE-798)."""
    if not isinstance(env_var, str) or not env_var:
        raise ValueError("env_var must be a non-empty string")
    value = os.environ.get(env_var, "")
    if not value:
        raise RuntimeError(f"Required environment secret '{env_var}' is not set")
    return value
