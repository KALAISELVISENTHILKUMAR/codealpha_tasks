# College Project Presentation & Viva Guide

Use this quick reference when presenting or defending this project during a college viva or internship evaluation.

---

## 1. Elevator Pitch (30 Seconds)

> "This project implements an automated **Secure Coding Review Suite** in pure Python with zero external dependencies. It uses Python's `ast` module to statically scan source code for OWASP Top 10 and CWE vulnerabilities—including SQL injection, XSS, timing-unsafe comparisons, hardcoded secrets, weak hashing, path traversal, and unsafe `eval()`—pairs every flaw with a remediated implementation, verifies the fixes safely in memory with unit tests, and outputs an interactive HTML security audit dashboard."

---

## 2. Live Demo Script (1-Command Presentation)

1. Run `python run.py --open` (or `python run.py -i` for the interactive menu).
2. Show the terminal output:
   - **Before Remediation**: `examples/flawed_app.py.txt` triggers findings across `SCR-01` through `SCR-07`.
   - **After Remediation**: `audit_demo/secure_app.py` scores **0 findings**.
   - **Live Defensive Checks**: Point out how `find_user_by_name` treats `"' OR '1'='1"` as literal data rather than SQL syntax, and `safe_join_path` blocks `../../etc/passwd`.
   - **Unit Tests**: Show all automated tests passing.
3. Show the generated HTML dashboard (`reports/security_audit_report.html`) in the browser.
4. Bonus demo: Run `python run.py scan <any_file.py>` to show the scanner works on any Python file.

---

## 3. Common Viva Questions & Answers

**Q1: Why did you build an AST scanner instead of just using regex (`grep`)?**  
A: Regex cannot distinguish between actual executable code and comments or string literals, which causes high false positives. Python's `ast` (Abstract Syntax Tree) module parses code into structural nodes (`ast.Call`, `ast.Compare`, `ast.JoinedStr`), allowing the scanner to check *how* functions like `cursor.execute()` or `open()` are actually invoked and ignore comments/docstrings.

**Q2: Why does parameterized SQL (`?`) prevent SQL Injection?**  
A: Parameter binding sends the SQL template and the user value in separate channels to the database engine. The query structure is compiled before the value is bound, so characters like `'` or `--` inside the input are strictly treated as literal data, never SQL syntax.

**Q3: Why isn't `==` safe for comparing API tokens or HMAC digests?**  
A: Standard string equality (`==`) can return `False` on the very first mismatched byte, creating tiny timing differences (a timing side-channel, CWE-208). `secrets.compare_digest()` takes constant time regardless of where strings differ.

**Q4: Why is MD5 bad for passwords even though it's a hash function?**  
A: MD5 is cryptographically broken (collision attacks) and intentionally fast—modern GPUs can compute billions of MD5 hashes per second, and unsalted hashes are vulnerable to rainbow tables. `hashlib.pbkdf2_hmac("sha256", ...)` uses a unique random 16-byte salt and 200,000 iterations to slow down brute-force attacks.

**Q5: How does `safe_join_path` stop Path Traversal (`../`)?**  
A: First it rejects disallowed characters and `..` segments using a strict allowlist. Then it calls `.resolve()` on both the base directory and candidate path and verifies `candidate.is_relative_to(base_path)` so resolved paths cannot escape the sandbox directory.

**Q6: Why is `examples/flawed_app.py.txt` saved with a `.py.txt` extension?**  
A: So it cannot be accidentally imported or executed by Python or test runners. It remains inert static-review evidence while still being readable by our AST scanner.

**Q7: What are the limitations of this custom scanner?**  
A: It performs intra-procedural (single-function) AST analysis rather than full inter-procedural taint tracking across multiple modules/files. For production CI pipelines, it complements established tools like Bandit, Semgrep, and manual peer review.
