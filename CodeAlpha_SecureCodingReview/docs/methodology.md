# Review Methodology

## Review procedure

1. **Set scope:** identify the only source under review (`examples/flawed_app.py.txt`) and confirm no external application, service, or database is in scope.
2. **Trace inputs:** follow the supplied name/token into query construction, returned HTML, and comparison logic.
3. **Inspect sinks:** identify SQL execution, browser-rendered text, and secret comparison as distinct contexts requiring distinct defenses.
4. **Record findings:** document concise evidence, plausible impact, severity rationale, remediation, and residual risk without providing exploit payloads.
5. **Create corrected examples:** show bound SQL parameters, HTML text encoding, a standard constant-time comparison primitive, and narrowly defined input validation.
6. **Verify safely:** run unit tests against only the corrected helpers. SQLite is opened only with `:memory:` and holds disposable sample rows.

## Boundaries

This is a lightweight educational exercise, not a penetration test, codebase-wide static analysis, threat model, compliance review, or assurance claim. It does not test framework configuration, deployment, authentication, authorization, concurrency, dependencies, secrets management, or any real system. The intentionally flawed sample is stored as plain text with a `.py.txt` suffix and is not imported or executed. The tests use no real credentials, network, or persistent data.
