"""AST-based static security scanner for Python source code.

This educational analyzer inspects Python AST nodes to detect common secure
coding flaws (SQL injection, unescaped HTML, timing-unsafe secret comparison,
hardcoded secrets, weak hashing, path traversal, and dangerous code execution)
using only the Python standard library.
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_SQL_KEYWORDS_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER)\b",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(r"<[A-Za-z!/][^>]*>")
_SECRET_COMPARE_NAMES = (
    "token",
    "secret",
    "api_key",
    "apikey",
    "signature",
    "digest",
    "hmac",
    "auth_key",
    "password_hash",
)
_HARDCODED_SECRET_NAMES = (
    "secret",
    "api_secret",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "private_key",
    "auth_token",
    "access_token",
)
_IGNORED_DIRS = {"__pycache__", ".venv", "venv", ".git", "reports", ".pytest_cache"}
_SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


@dataclass(frozen=True)
class Finding:
    """Single static analysis finding emitted by :class:`SecurityScanner`."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    file_path: str
    line: int
    col: int
    snippet: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass
class ScanResult:
    """Aggregated static scan results across one or more files."""

    scanned_files: list[str]
    findings: list[Finding]
    errors: list[str]

    @property
    def summary_by_severity(self) -> dict[str, int]:
        """Count findings grouped by severity level."""
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of the scan."""
        return {
            "scanned_files": self.scanned_files,
            "total_files": len(self.scanned_files),
            "total_findings": len(self.findings),
            "summary_by_severity": self.summary_by_severity,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _extract_string_fragments(node: ast.AST) -> list[str]:
    """Collect constant string fragments inside formatting/concatenation AST nodes."""
    fragments: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            fragments.append(child.value)
    return fragments


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    """Return True if node builds a string dynamically via +, %, .format, or f-string."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _is_escape_call(node: ast.AST) -> bool:
    """Return True if node calls an HTML escape helper."""
    if not isinstance(node, ast.Call):
        return False
    name = _get_call_name(node)
    return name in {"escape", "html.escape", "markupsafe.escape"}


def _has_unescaped_html_interpolation(node: ast.AST) -> bool:
    """Return True if node assembles HTML tags with at least one unescaped dynamic value."""
    if not _is_dynamic_string_expr(node):
        return False
    combined_literals = "".join(_extract_string_fragments(node))
    if not _HTML_TAG_RE.search(combined_literals):
        return False

    if isinstance(node, ast.JoinedStr):
        formatted = [v for v in node.values if isinstance(v, ast.FormattedValue)]
        return any(not _is_escape_call(v.value) for v in formatted)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = _flatten_add(node)
        non_constants = [p for p in parts if not isinstance(p, ast.Constant)]
        return any(not _is_escape_call(p) for p in non_constants)

    return True


def _flatten_add(node: ast.AST) -> list[ast.AST]:
    """Flatten left/right chains of binary '+' expressions."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add(node.left) + _flatten_add(node.right)
    return [node]


def _get_call_name(node: ast.Call) -> str:
    """Resolve dotted name for simple Call expressions (e.g. 'hashlib.md5')."""
    parts: list[str] = []
    cur: ast.AST = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _get_identifier_name(node: ast.AST) -> str:
    """Extract lowercase identifier from a Name or Attribute node."""
    if isinstance(node, ast.Name):
        return node.id.lower()
    if isinstance(node, ast.Attribute):
        return node.attr.lower()
    return ""


def _looks_like_sql_string(node: ast.AST) -> bool:
    """Check whether string literals in node look like a SQL statement."""
    combined = " ".join(_extract_string_fragments(node))
    return bool(_SQL_KEYWORDS_RE.search(combined))


class _AstSecurityVisitor(ast.NodeVisitor):
    """Per-file AST visitor collecting security findings."""

    def __init__(self, source: str, file_path: str) -> None:
        self.lines = source.splitlines()
        self.file_path = file_path
        self.findings: list[Finding] = []
        # Scope-local tracking of variable names assigned dynamic SQL or path strings
        self._scope_stack: list[dict[str, str]] = [{}]

    def _current_scope(self) -> dict[str, str]:
        return self._scope_stack[-1]

    def _snippet(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()
        return ""

    def _add_finding(
        self,
        *,
        rule_id: str,
        title: str,
        severity: str,
        cwe: str,
        owasp: str,
        node: ast.AST,
        message: str,
        remediation: str,
    ) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                cwe=cwe,
                owasp=owasp,
                file_path=self.file_path,
                line=line,
                col=col,
                snippet=self._snippet(line),
                message=message,
                remediation=remediation,
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scope_stack.append({})
        self.generic_visit(node)
        self._scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scope_stack.append({})
        self.generic_visit(node)
        self._scope_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_assignment(target, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_assignment(node.target, node.value, node)
        self.generic_visit(node)

    def _check_assignment(
        self, target: ast.AST, value: ast.AST, stmt: ast.AST
    ) -> None:
        target_name = _get_identifier_name(target)
        if not target_name:
            return

        # Track dynamic SQL or dynamic path variable assignments within scope
        if _is_dynamic_string_expr(value):
            if _looks_like_sql_string(value):
                self._current_scope()[target_name] = "dynamic_sql"
            elif any(
                token in target_name for token in ("path", "file", "filepath", "dir")
            ):
                self._current_scope()[target_name] = "dynamic_path"
        elif isinstance(target, ast.Name) and target_name in self._current_scope():
            self._current_scope().pop(target_name, None)

        # SCR-05: Hardcoded secret assignment
        if (
            isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and len(value.value) >= 8
            and any(kw in target_name for kw in _HARDCODED_SECRET_NAMES)
            and "env" not in target_name
        ):
            self._add_finding(
                rule_id="SCR-05",
                title="Hardcoded secret or credential in source",
                severity="HIGH",
                cwe="CWE-798",
                owasp="A07:2021 Identification & Auth Failures",
                node=stmt,
                message=(
                    f"Variable '{target_name}' appears to assign a hardcoded secret literal."
                ),
                remediation=(
                    "Load secrets from environment variables or a secret manager "
                    "(e.g., get_configured_secret)."
                ),
            )

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None and _has_unescaped_html_interpolation(node.value):
            self._add_finding(
                rule_id="SCR-02",
                title="Unescaped HTML string assembly (XSS risk)",
                severity="MEDIUM",
                cwe="CWE-79",
                owasp="A03:2021 Injection",
                node=node,
                message=(
                    "Dynamic value is combined into an HTML fragment without html.escape()."
                ),
                remediation=(
                    "Escape untrusted text with html.escape(value, quote=True) or use "
                    "an auto-escaping template engine."
                ),
            )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left = node.left
            right = node.comparators[0]
            # Ignore comparisons against None, booleans, or empty strings
            if not (
                (isinstance(right, ast.Constant) and right.value in (None, True, False, ""))
                or (isinstance(left, ast.Constant) and left.value in (None, True, False, ""))
            ):
                left_name = _get_identifier_name(left)
                right_name = _get_identifier_name(right)
                if any(kw in left_name for kw in _SECRET_COMPARE_NAMES) or any(
                    kw in right_name for kw in _SECRET_COMPARE_NAMES
                ):
                    self._add_finding(
                        rule_id="SCR-03",
                        title="Non-constant-time secret comparison",
                        severity="MEDIUM",
                        cwe="CWE-208",
                        owasp="A02:2021 Cryptographic Failures",
                        node=node,
                        message=(
                            "Secret-like values compared with '==' or '!=' instead of "
                            "constant-time comparison."
                        ),
                        remediation=(
                            "Use secrets.compare_digest(expected, supplied) after "
                            "validating matching types."
                        ),
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = _get_call_name(node)

        # SCR-01: SQL injection via dynamic query string in execute()/executemany()
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"execute", "executemany"}
            and node.args
        ):
            sql_arg = node.args[0]
            is_tainted_var = (
                isinstance(sql_arg, ast.Name)
                and self._current_scope().get(sql_arg.id.lower()) == "dynamic_sql"
            )
            is_inline_dynamic = _is_dynamic_string_expr(sql_arg) and _looks_like_sql_string(
                sql_arg
            )
            if is_tainted_var or is_inline_dynamic:
                self._add_finding(
                    rule_id="SCR-01",
                    title="SQL query built via string formatting/concatenation",
                    severity="HIGH",
                    cwe="CWE-89",
                    owasp="A03:2021 Injection",
                    node=node,
                    message=(
                        "Dynamic string passed to SQL execute(); untrusted data can alter query syntax."
                    ),
                    remediation=(
                        "Use a constant SQL statement with bound parameters: "
                        "cursor.execute('... WHERE col = ?', (value,))."
                    ),
                )

        # SCR-05B: Weak hash algorithm (MD5 / SHA-1)
        if call_name in {"hashlib.md5", "hashlib.sha1"} or (
            call_name == "hashlib.new"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and str(node.args[0].value).lower() in {"md5", "sha1"}
        ):
            self._add_finding(
                rule_id="SCR-05",
                title="Weak cryptographic hash function (MD5/SHA-1)",
                severity="MEDIUM",
                cwe="CWE-327",
                owasp="A02:2021 Cryptographic Failures",
                node=node,
                message=(
                    f"Call to '{call_name}' uses a broken/fast hash unsuitable for passwords or security."
                ),
                remediation=(
                    "Use hashlib.pbkdf2_hmac('sha256', ...) with a random salt for passwords, "
                    "or SHA-256/SHA-3 for integrity."
                ),
            )

        # SCR-06: Path traversal in open()
        if call_name == "open" and node.args:
            path_arg = node.args[0]
            is_dynamic_path_var = (
                isinstance(path_arg, ast.Name)
                and self._current_scope().get(path_arg.id.lower()) == "dynamic_path"
            )
            if is_dynamic_path_var or _is_dynamic_string_expr(path_arg):
                self._add_finding(
                    rule_id="SCR-06",
                    title="Unvalidated dynamic file path in open()",
                    severity="HIGH",
                    cwe="CWE-22",
                    owasp="A01:2021 Broken Access Control",
                    node=node,
                    message=(
                        "File path constructed dynamically without canonical directory boundary verification."
                    ),
                    remediation=(
                        "Validate filename allowlist and verify Path.resolve().is_relative_to(base_dir) "
                        "(see safe_join_path)."
                    ),
                )

        # SCR-07: Dangerous dynamic execution / shell / unsafe deserialization
        if call_name in {"eval", "exec"}:
            self._add_finding(
                rule_id="SCR-07",
                title=f"Dangerous dynamic code execution ({call_name})",
                severity="HIGH",
                cwe="CWE-94",
                owasp="A03:2021 Injection",
                node=node,
                message=f"'{call_name}()' executes arbitrary Python code if given untrusted input.",
                remediation="Use ast.literal_eval() for literals or json.loads() for structured data.",
            )
        elif call_name in {"os.system", "os.popen"}:
            self._add_finding(
                rule_id="SCR-07",
                title=f"OS command execution via shell ({call_name})",
                severity="HIGH",
                cwe="CWE-78",
                owasp="A03:2021 Injection",
                node=node,
                message=f"'{call_name}()' invokes a system shell, creating command injection risk.",
                remediation="Use subprocess.run([...], shell=False) with an explicit argument list.",
            )
        elif call_name.startswith("subprocess.") and any(
            kw.arg == "shell"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        ):
            self._add_finding(
                rule_id="SCR-07",
                title="Subprocess invoked with shell=True",
                severity="HIGH",
                cwe="CWE-78",
                owasp="A03:2021 Injection",
                node=node,
                message="subprocess call sets shell=True, enabling shell metacharacter injection.",
                remediation="Pass an argument sequence with shell=False (default).",
            )
        elif call_name in {"pickle.loads", "pickle.load"}:
            self._add_finding(
                rule_id="SCR-07",
                title="Unsafe pickle deserialization",
                severity="HIGH",
                cwe="CWE-502",
                owasp="A08:2021 Software & Data Integrity Failures",
                node=node,
                message=f"'{call_name}()' can execute arbitrary code when loading untrusted bytes.",
                remediation="Use JSON or another data-only serialization format.",
            )

        self.generic_visit(node)


def scan_source(source: str, file_path: str = "<memory>") -> list[Finding]:
    """Parse Python source code and return sorted static security findings."""
    tree = ast.parse(source, filename=file_path)
    visitor = _AstSecurityVisitor(source=source, file_path=file_path)
    visitor.visit(tree)
    return sorted(
        visitor.findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), f.line, f.rule_id),
    )


def _iter_python_targets(root: Path) -> list[Path]:
    """Collect .py and .py.txt files under root while skipping ignored folders."""
    if root.is_file():
        return [root]
    targets: list[Path] = []
    for path in sorted(root.rglob("*")):
        if any(part in _IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file() and (
            path.suffix == ".py" or path.name.endswith(".py.txt")
        ):
            targets.append(path)
    return targets


def scan_path(target: Path | str) -> ScanResult:
    """Scan a file or directory of Python source files (.py or .py.txt)."""
    root = Path(target)
    if not root.exists():
        return ScanResult(
            scanned_files=[],
            findings=[],
            errors=[f"Target path does not exist: {root}"],
        )

    files = _iter_python_targets(root)
    scanned: list[str] = []
    findings: list[Finding] = []
    errors: list[str] = []

    for file_path in files:
        try:
            content = file_path.read_text(encoding="utf-8")
            file_findings = scan_source(content, file_path=str(file_path))
            scanned.append(str(file_path))
            findings.extend(file_findings)
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {file_path}:{exc.lineno}: {exc.msg}")
        except OSError as exc:
            errors.append(f"Could not read {file_path}: {exc}")

    findings.sort(
        key=lambda f: (f.file_path, _SEVERITY_ORDER.get(f.severity, 99), f.line)
    )
    return ScanResult(scanned_files=scanned, findings=findings, errors=errors)
