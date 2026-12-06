# CodeAlpha Secure Coding Review — Task 3

A self-contained, **zero-dependency** Python cybersecurity project demonstrating end-to-end **Secure Coding Review**: an AST-based Static Security Scanner, Before-vs-After vulnerable/remediated code comparison, live in-memory defensive verification demos, automated `unittest` coverage, and an auto-generated **HTML Audit Dashboard**.

> **Scope & Safety:** This is an educational secure-coding review suite. The intentionally vulnerable sample (`examples/flawed_app.py.txt`) is stored as plain text, never imported or executed, and all live verification checks run safely in memory (`:memory:` SQLite and temporary directories).

---

## Quick Start (One Easy Command)

From the project root (Python 3.10+, no `pip install` required):

```sh
python run.py
```

On Windows, you can also just run:

```bat
run.bat
```

**What this single command does automatically:**
1. Runs the **AST Static Security Scanner** on `examples/flawed_app.py.txt` (**Before Remediation**) and `audit_demo/secure_app.py` (**After Remediation**).
2. Executes **7 Live Defensive Demos** in memory (SQL injection, XSS escaping, constant-time token comparison, allowlist validation, PBKDF2 password hashing, path traversal guard, and safe literal parsing).
3. Runs the full **Unit Test Suite** (`unittest`).
4. Exports a polished **HTML Audit Dashboard** (`reports/security_audit_report.html`) and JSON output (`reports/audit_results.json`).

---

## Useful CLI Commands

| Command | Purpose |
|---|---|
| `python run.py` | Run the full showcase (scan + demos + tests + HTML/JSON report) |
| `python run.py --open` | Run full showcase and open the HTML dashboard in your browser |
| `python run.py scan <file_or_dir>` | Scan any Python file or folder with the AST security scanner |
| `python run.py demo` | Run only the 7 safe in-memory defensive demos |
| `python run.py test` | Run all unit tests |
| `python run.py report --open` | Generate and open the HTML Security Audit Dashboard |
| `python run.py -i` | Launch an interactive menu (ideal for live college viva demos) |
| `python run.py --json scan examples` | Output structured JSON for automation/CI |

You can also run as a module: `python -m audit_demo` or standard tests directly: `python -m unittest discover -s tests -v`.

---

## Vulnerabilities & Remediations Covered

| ID | Severity | CWE | OWASP Top 10 (2021) | Flawed Pattern | Remediated Helper (`audit_demo/secure_app.py`) |
|---|---|---|---|---|---|
| **SCR-01** | High | CWE-89 | A03: Injection | `%` / f-string SQL query assembly | `find_user_by_name` (`?` parameter binding) |
| **SCR-02** | Medium | CWE-79 | A03: Injection | Unescaped HTML concatenation | `render_greeting_html` (`html.escape`) |
| **SCR-03** | Medium | CWE-208 | A02: Crypto Failures | `==` comparison on secret tokens | `token_matches` (`secrets.compare_digest`) |
| **SCR-04** | Low | CWE-20 | A03: Injection | Unconstrained input boundary | `validate_user_name` (strict ASCII allowlist) |
| **SCR-05** | High/Med | CWE-798 / CWE-327 | A07 / A02 | Hardcoded secrets & unsalted MD5 | `get_configured_secret`, `hash_password` (PBKDF2-SHA256) |
| **SCR-06** | High | CWE-22 | A01: Broken Access Control | Raw path concatenation in `open()` | `safe_join_path` (canonical `resolve().is_relative_to`) |
| **SCR-07** | High | CWE-94 / CWE-78 | A03: Injection | `eval()`, `os.system()`, `shell=True` | `parse_safe_literal` (`ast.literal_eval`) |

---

## Repository Structure

```text
CodeAlpha_SecureCodingReview/
├── run.py                      # One-command launcher
├── run.bat                     # Windows quick launcher
├── pyproject.toml              # Package metadata & console script entry point
├── audit_demo/
│   ├── __init__.py             # Public helper exports
│   ├── __main__.py             # Enables `python -m audit_demo`
│   ├── cli.py                  # Colorized CLI & interactive viva menu
│   ├── demos.py                # 7 safe in-memory defensive demos
│   ├── report_generator.py     # Self-contained HTML & JSON report builder
│   ├── scanner.py              # AST-based Python static security analyzer
│   └── secure_app.py           # Remediated secure coding helpers
├── examples/
│   └── flawed_app.py.txt       # Source-only intentionally flawed snippet (never executed)
├── tests/
│   ├── test_cli.py             # CLI, demo & report tests
│   ├── test_scanner.py         # AST scanner rule & zero-false-positive tests
│   └── test_secure_app.py      # Secure helper unit tests
└── docs/
    ├── audit_report.md         # Detailed findings, evidence, impact & residual risk
    ├── methodology.md          # Review process & scope boundaries
    ├── reflection.md           # Learning reflection
    ├── security_checklist.md   # Reusable secure coding checklist
    └── viva_guide.md           # College project presentation & viva Q&A guide
```

---

## Documentation & College Viva Prep

- [`docs/audit_report.md`](docs/audit_report.md) — Formal audit findings, CWE/OWASP mapping, evidence, and residual risk.
- [`docs/methodology.md`](docs/methodology.md) — Static/manual review methodology and boundaries.
- [`docs/security_checklist.md`](docs/security_checklist.md) — Reusable review checklist.
- [`docs/viva_guide.md`](docs/viva_guide.md) — Key concepts and answers for college viva / internship review.
- [`docs/reflection.md`](docs/reflection.md) — Summary reflection.

## License

MIT; see [`LICENSE`](LICENSE).
