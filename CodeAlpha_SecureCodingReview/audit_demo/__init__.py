"""CodeAlpha Secure Coding Review — Educational Static Analysis & Remediation Suite."""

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

__version__ = "2.0.0"

__all__ = [
    "__version__",
    "find_user_by_name",
    "get_configured_secret",
    "hash_password",
    "parse_safe_literal",
    "render_greeting_html",
    "safe_join_path",
    "token_matches",
    "validate_user_name",
    "verify_password",
]
