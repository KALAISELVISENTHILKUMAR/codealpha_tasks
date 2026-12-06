"""HTML and JSON security audit report generators (zero external dependencies)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from audit_demo.demos import DemoOutcome
from audit_demo.scanner import Finding, ScanResult


def _severity_badge_class(severity: str) -> str:
    return {
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
    }.get(severity.upper(), "badge-low")


def _render_finding_row(finding: Finding) -> str:
    badge = _severity_badge_class(finding.severity)
    return (
        "<tr>"
        f"<td><strong>{escape(finding.rule_id, quote=True)}</strong></td>"
        f"<td><span class='badge {escape(badge, quote=True)}'>"
        f"{escape(finding.severity, quote=True)}</span></td>"
        f"<td><code>{escape(finding.cwe, quote=True)}</code><br>"
        f"<small>{escape(finding.owasp, quote=True)}</small></td>"
        f"<td><strong>{escape(finding.title, quote=True)}</strong><br>"
        f"<small>{escape(finding.message, quote=True)}</small></td>"
        f"<td><code>{escape(Path(finding.file_path).name, quote=True)}:"
        f"{escape(str(finding.line), quote=True)}</code>"
        f"<pre class='snippet'>{escape(finding.snippet, quote=True)}</pre></td>"
        f"<td>{escape(finding.remediation, quote=True)}</td>"
        "</tr>"
    )


def _render_demo_card(demo: DemoOutcome) -> str:
    status_label = "PASS" if demo.passed else "FAIL"
    status_class = "status-pass" if demo.passed else "status-fail"
    return (
        "<div class='card demo-card'>"
        "<div class='demo-head'>"
        f"<span><strong>{escape(demo.rule_id, quote=True)}</strong> · "
        f"{escape(demo.title, quote=True)} "
        f"<code>({escape(demo.cwe, quote=True)})</code></span>"
        f"<span class='badge {escape(status_class, quote=True)}'>"
        f"{escape(status_label, quote=True)}</span>"
        "</div>"
        f"<p><strong>Flawed:</strong> <code>{escape(demo.vulnerable_pattern, quote=True)}</code></p>"
        f"<p><strong>Remediated:</strong> <code>{escape(demo.secure_function, quote=True)}</code></p>"
        f"<p><strong>Test Input:</strong> <code>{escape(demo.test_input, quote=True)}</code></p>"
        f"<p><strong>Observed:</strong> {escape(demo.observed_output, quote=True)}</p>"
        "</div>"
    )


def generate_reports(
    *,
    output_dir: Path | str,
    flawed_scan: ScanResult,
    secure_scan: ScanResult,
    demos: list[DemoOutcome],
    test_summary: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Write HTML and JSON audit reports to output_dir and return their paths."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    json_path = out_path / "audit_results.json"
    html_path = out_path / "security_audit_report.html"

    payload = {
        "project": "CodeAlpha Secure Coding Review — Task 3",
        "generated_at": timestamp,
        "flawed_scan": flawed_scan.to_dict(),
        "secure_scan": secure_scan.to_dict(),
        "demos": [d.to_dict() for d in demos],
        "tests": test_summary or {},
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    sev_counts = flawed_scan.summary_by_severity
    demos_passed = sum(1 for d in demos if d.passed)
    tests_run = (test_summary or {}).get("tests_run", 0)
    tests_ok = (test_summary or {}).get("was_successful", False)
    test_badge = "PASS" if tests_ok else ("N/A" if not test_summary else "FAIL")

    findings_rows = "\n".join(_render_finding_row(f) for f in flawed_scan.findings)
    if not findings_rows:
        findings_rows = "<tr><td colspan='6'>No static findings detected.</td></tr>"

    demo_cards = "\n".join(_render_demo_card(d) for d in demos)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CodeAlpha Secure Coding Review — Audit Report</title>
  <style>
    :root {{
      --bg: #0f172a;
      --surface: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --high: #ef4444;
      --medium: #f59e0b;
      --low: #3b82f6;
      --pass: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem 1.25rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.25rem;
      margin-bottom: 1.75rem;
    }}
    h1 {{ margin: 0 0 0.35rem 0; font-size: 1.75rem; color: #f8fafc; }}
    h2 {{ margin-top: 2rem; font-size: 1.25rem; color: var(--accent); }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 1rem;
      margin-bottom: 1.75rem;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.1rem;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-value {{ font-size: 1.75rem; font-weight: 700; margin-top: 0.25rem; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 0.75rem 0.85rem;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: #0b1220; color: #cbd5e1; font-weight: 600; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      background: #0b1220;
      padding: 0.12rem 0.35rem;
      border-radius: 4px;
      font-size: 0.84rem;
      color: #bae6fd;
    }}
    pre.snippet {{
      margin: 0.4rem 0 0 0;
      padding: 0.45rem 0.6rem;
      background: #0b1220;
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow-x: auto;
      font-size: 0.8rem;
      color: #fca5a5;
    }}
    .badge {{
      display: inline-block;
      padding: 0.18rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-high {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid var(--high); }}
    .badge-medium {{ background: rgba(245, 158, 11, 0.2); color: #fcd34d; border: 1px solid var(--medium); }}
    .badge-low {{ background: rgba(59, 130, 246, 0.2); color: #93c5fd; border: 1px solid var(--low); }}
    .status-pass {{ background: rgba(34, 197, 94, 0.2); color: #86efac; border: 1px solid var(--pass); }}
    .status-fail {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid var(--high); }}
    .demo-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 1rem;
    }}
    .demo-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
      margin-bottom: 0.6rem;
    }}
    .demo-card p {{ margin: 0.3rem 0; font-size: 0.88rem; }}
    footer {{
      margin-top: 2.5rem;
      padding-top: 1rem;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.84rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>CodeAlpha Secure Coding Review — Audit Dashboard</h1>
      <div class="meta">Generated: {escape(timestamp, quote=True)} · Educational Static Analysis &amp; Remediation Suite</div>
    </header>

    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Flawed Sample Findings</div>
        <div class="kpi-value">{len(flawed_scan.findings)}</div>
        <div class="meta">High: {sev_counts.get("HIGH", 0)} · Medium: {sev_counts.get("MEDIUM", 0)} · Low: {sev_counts.get("LOW", 0)}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Remediated Module Findings</div>
        <div class="kpi-value">{len(secure_scan.findings)}</div>
        <div class="meta">Target: audit_demo/secure_app.py</div>
      </div>
      <div class="card">
        <div class="kpi-label">Live Defensive Demos</div>
        <div class="kpi-value">{demos_passed}/{len(demos)}</div>
        <div class="meta">In-memory verification passed</div>
      </div>
      <div class="card">
        <div class="kpi-label">Unit Test Suite</div>
        <div class="kpi-value">{escape(test_badge, quote=True)}</div>
        <div class="meta">Tests executed: {tests_run}</div>
      </div>
    </section>

    <h2>1. Static Analysis Findings (Before Remediation)</h2>
    <table>
      <thead>
        <tr>
          <th>Rule</th>
          <th>Severity</th>
          <th>CWE / OWASP</th>
          <th>Finding</th>
          <th>Evidence</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        {findings_rows}
      </tbody>
    </table>

    <h2>2. Remediated Verification (Live In-Memory Checks)</h2>
    <div class="demo-grid">
      {demo_cards}
    </div>

    <footer>
      Scope note: Static findings above were produced by the project's AST scanner on the inert source-only training snippet
      (<code>examples/flawed_app.py.txt</code>) and compared against <code>audit_demo/secure_app.py</code>.
    </footer>
  </div>
</body>
</html>
"""
    html_path.write_text(html_content, encoding="utf-8")
    return html_path, json_path
