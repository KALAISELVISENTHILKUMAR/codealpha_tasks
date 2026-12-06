# Secure Coding Audit Report (Educational Example)

**Project:** CodeAlpha Secure Coding Review — Task 3  
**Review type:** Automated AST static analysis + manual source review of a deliberately constructed teaching example  
**Status:** Findings are illustrative; no external/production application was audited  
**Date:** 2026-12-06

## Executive summary

The source-only toy snippet (`examples/flawed_app.py.txt`) illustrates seven common secure-coding flaws across injection, broken access control, cryptographic failures, and hardcoded credentials. The project pairs a custom Python AST static analyzer (`audit_demo/scanner.py`) with remediated helpers (`audit_demo/secure_app.py`), in-memory verification demos (`audit_demo/demos.py`), and an HTML/JSON audit dashboard (`audit_demo/report_generator.py`). Running the scanner confirms all seeded issues are flagged in `examples/flawed_app.py.txt` while `audit_demo/secure_app.py` produces 0 findings.

## Scope and methodology

Reviewed `examples/flawed_app.py.txt` against `audit_demo/secure_app.py` using both AST static analysis and manual data-flow inspection. Behavior of the remediated functions was verified using Python `unittest`, an in-memory SQLite database, and temporary directories. No network services, external targets, or live credentials are used. See [`methodology.md`](methodology.md) for boundaries.

## Findings

### SCR-01 — SQL query constructed with string interpolation (`CWE-89`)
- **Severity:** High (illustrative)
- **Evidence:** `lookup_user` builds a SQL query via `%` formatting and passes it to `cursor.execute(query)`.
- **Impact:** Untrusted input can alter SQL structure and expose or modify data.
- **Remediation:** `find_user_by_name` uses a constant parameterized query (`WHERE display_name = ?`) and passes `(name,)` separately.
- **Residual risk:** Parameterization binds values, not SQL identifiers (table/column names); dynamic identifiers require strict allowlists.

### SCR-02 — Untrusted content returned without HTML encoding (`CWE-79`)
- **Severity:** Medium (illustrative)
- **Evidence:** `greeting_html` concatenates `supplied_name` directly into `<p>Hello, ...</p>`.
- **Impact:** Unencoded markup can be interpreted by a browser (Cross-Site Scripting).
- **Remediation:** `render_greeting_html` escapes text using `html.escape(name, quote=True)`.
- **Residual risk:** HTML body escaping does not protect JavaScript, CSS, or URL contexts; use context-aware auto-escaping templates.

### SCR-03 — Ordinary equality for secret token comparison (`CWE-208`)
- **Severity:** Medium (illustrative)
- **Evidence:** `check_token` compares `expected_token == supplied_token`.
- **Impact:** Variable-time comparison can leak information via timing side channels in sensitive contexts.
- **Remediation:** `token_matches` validates string types and calls `secrets.compare_digest`.
- **Residual risk:** Constant-time comparison does not replace token generation, rotation, expiry, or transport security.

### SCR-04 — Missing boundary validation contract (`CWE-20`)
- **Severity:** Low (illustrative)
- **Evidence:** Flawed helpers accept arbitrary types and unbounded lengths.
- **Impact:** Unexpected types or lengths cause downstream errors or inconsistent handling.
- **Remediation:** `validate_user_name` enforces a strict 1–32 character ASCII allowlist (`[A-Za-z0-9_-]`).
- **Residual risk:** Input validation is defense-in-depth and never replaces parameterization or output encoding.

### SCR-05 — Hardcoded secret & weak unsalted MD5 password hashing (`CWE-798`, `CWE-327`, `CWE-916`)
- **Severity:** High / Medium (illustrative)
- **Evidence:** `API_SECRET_TOKEN` embeds a literal secret in source; `hash_password_legacy` hashes passwords with unsalted `hashlib.md5`.
- **Impact:** Source-embedded secrets leak via repositories; unsalted MD5 allows rapid offline cracking and rainbow-table lookups.
- **Remediation:** `get_configured_secret` loads secrets from `os.environ` (failing closed if missing); `hash_password` and `verify_password` use 200,000-iteration salted `hashlib.pbkdf2_hmac("sha256", ...)` with `secrets.compare_digest`.
- **Residual risk:** Production deployments should prefer Argon2id/scrypt where available and manage secrets via a dedicated vault/secret manager.

### SCR-06 — Unvalidated path concatenation in `open()` (`CWE-22`)
- **Severity:** High (illustrative)
- **Evidence:** `read_user_file` builds `base_dir + "/" + filename` and passes it to `open()`.
- **Impact:** Inputs containing `..` segments can escape `base_dir` (Path Traversal).
- **Remediation:** `safe_join_path` enforces a strict filename allowlist and confirms `Path.resolve().is_relative_to(base_path)`.
- **Residual risk:** Symbolic links inside `base_dir` pointing outside could still resolve externally unless symlink policies are enforced.

### SCR-07 — Dynamic code evaluation via `eval()` (`CWE-94`)
- **Severity:** High (illustrative)
- **Evidence:** `evaluate_config` passes raw text directly to `eval(raw_expr)`.
- **Impact:** Arbitrary Python code execution if untrusted input reaches `eval()`.
- **Remediation:** `parse_safe_literal` uses `ast.literal_eval` to parse only safe Python literal structures.
- **Residual risk:** Deeply nested literals can still consume memory/recursion; bound input size before parsing in production.

## Verification

Run `python run.py` from the repository root to execute the AST scanner, all 7 in-memory defensive demos, the complete `unittest` suite, and generate `reports/security_audit_report.html` + `reports/audit_results.json`.
