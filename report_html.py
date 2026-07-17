"""
Renders an AuditReport into a branded Vritra Lab HTML report — the
client-facing deliverable. Self-contained single file (logo embedded as
base64) so it can be emailed or handed over without broken asset links.
Also convertible to PDF via weasyprint (see render_pdf below).
"""
from __future__ import annotations
import base64
import html as htmllib
from pathlib import Path
from models import AuditReport, Severity
from report import select_priority_findings, CHECK_DESCRIPTIONS

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

SEV_COLORS = {
    Severity.CRITICAL: "#7b2ff7",
    Severity.HIGH: "#c1121f",
    Severity.MEDIUM: "#e07b00",
    Severity.LOW: "#a68a00",
    Severity.INFO: "#5a5a5a",
}


def _e(s: str) -> str:
    """HTML-escape, since finding text may contain raw response bodies
    (e.g. reflected-input evidence, stack traces) that must not be
    interpreted as markup."""
    return htmllib.escape(str(s), quote=True)


def _logo_data_uri(logo_path: str | None) -> str:
    if not logo_path or not Path(logo_path).exists():
        return ""
    data = Path(logo_path).read_bytes()
    b64 = base64.b64encode(data).decode()
    ext = Path(logo_path).suffix.lstrip(".").lower()
    mime = {"jpg": "jpeg", "jpeg": "jpeg", "png": "png"}.get(ext, "jpeg")
    return f"data:image/{mime};base64,{b64}"


def render_html(report: AuditReport, logo_path: str | None = None,
                 title: str = "Vritra Lab — Black-Box Audit Report",
                 tagline: str = "Every stack has a weak point. We find yours.") -> str:
    counts = report.severity_counts()
    duration = (report.finished_at - report.started_at).total_seconds()
    sec_findings = [f for f in report.findings if f.category == "security"]
    perf_findings = [f for f in report.findings if f.category == "performance"]
    total = len(report.findings)
    logo_uri = _logo_data_uri(logo_path)

    def sev_badge(sev: Severity) -> str:
        color = SEV_COLORS[sev]
        return f'<span class="sev-badge" style="background:{color}">{sev.label()}</span>'

    def conf_tag(f) -> str:
        if f.confidence == "confirmed":
            return ""
        return f'<span class="conf-tag">{_e(f.confidence)}</span>'

    # ---- priority callout ----
    priority_html = ""
    if total:
        priority = select_priority_findings(report, n=3)
        items = "\n".join(
            f'<li><strong>{_e(f.title)}</strong> {sev_badge(f.severity)} '
            f'<code>{_e(f.endpoint)}</code></li>'
            for f in priority
        )
        priority_html = f"""
        <div class="callout">
          <div class="callout-label">If you fix nothing else, fix these first</div>
          <ol>{items}</ol>
          <div class="callout-footer">Every stack has a weak point. These are yours, ranked by what actually matters.</div>
        </div>"""

    # ---- severity summary table ----
    sev_rows = ""
    for sev in SEVERITY_ORDER:
        s_count = len([f for f in sec_findings if f.severity == sev])
        p_count = len([f for f in perf_findings if f.severity == sev])
        if s_count + p_count:
            sev_rows += (f"<tr><td>{sev_badge(sev)}</td><td>{s_count}</td>"
                         f"<td>{p_count}</td><td><strong>{s_count + p_count}</strong></td></tr>\n")

    # ---- benchmarks table ----
    bench_html = ""
    if report.benchmarks:
        rows = "\n".join(
            f"<tr><td><code>{_e(b.endpoint)}</code></td><td>{_e(b.label)}</td>"
            f"<td>{b.n}</td><td>{b.p50_ms:.0f}</td><td>{b.p95_ms:.0f}</td>"
            f"<td>{b.max_ms:.0f}</td><td>{b.error_rate*100:.0f}%</td></tr>"
            for b in report.benchmarks
        )
        bench_html = f"""
        <h2>Performance Benchmarks</h2>
        <p class="muted">Raw latency measurements, independent of severity thresholds — useful as a regression baseline for future audits.</p>
        <table class="data-table">
          <thead><tr><th>Endpoint</th><th>Scenario</th><th>n</th><th>p50 (ms)</th><th>p95 (ms)</th><th>max (ms)</th><th>Error rate</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>"""

    # ---- methodology ----
    checks_html = "\n".join(
        f"<li><strong>{_e(c)}</strong> — {_e(CHECK_DESCRIPTIONS.get(c, ''))}</li>"
        for c in report.checks_run
    )
    endpoints_html = "\n".join(f"<li><code>{_e(ep)}</code></li>" for ep in report.endpoints_tested)

    # ---- findings ----
    def render_findings_section(title: str, findings: list) -> str:
        if not findings:
            return f"<h2>{title}</h2><p class='muted'>No findings in this category.</p>"
        cards = []
        idx = 1
        for sev in SEVERITY_ORDER:
            for f in [x for x in findings if x.severity == sev]:
                cards.append(f"""
                <div class="finding-card sev-{sev.label().lower()}">
                  <div class="finding-head">
                    <span class="finding-idx">{idx}</span>
                    <h3>{_e(f.title)}</h3>
                    {sev_badge(f.severity)}{conf_tag(f)}
                  </div>
                  <div class="finding-meta">
                    <code>{_e(f.check_id)}</code> &middot; <code>{_e(f.endpoint)}</code>
                  </div>
                  <p><strong>Description:</strong> {_e(f.description)}</p>
                  <div class="evidence">
                    <div class="evidence-label">Evidence</div>
                    <pre>{_e(f.evidence)}</pre>
                  </div>
                  <p class="recommendation"><strong>Recommendation:</strong> {_e(f.recommendation)}</p>
                </div>""")
                idx += 1
        return f"<h2>{title}</h2>" + "\n".join(cards)

    security_html = render_findings_section("Security Findings", sec_findings)
    performance_html = render_findings_section("Performance Findings", perf_findings)

    exec_summary = ""
    if total == 0:
        exec_summary = ("No issues were identified by the automated checks run during "
                         "this audit. This does not guarantee the absence of "
                         "vulnerabilities or performance problems outside this tool's "
                         "scope &mdash; see <strong>Methodology</strong> for what was "
                         "and was not tested.")
    else:
        confirmed = len([f for f in report.findings if f.confidence == "confirmed"])
        likely = total - confirmed
        conf_note = (f" Of these, <strong>{confirmed}</strong> are directly confirmed "
                      f"by observed behavior and <strong>{likely}</strong> are heuristic "
                      f"and worth a quick manual check." if likely else "")
        exec_summary = (f"This audit identified <strong>{total} finding(s)</strong> "
                         f"&mdash; <strong>{len(sec_findings)} security</strong>, "
                         f"<strong>{len(perf_findings)} performance</strong> &mdash; "
                         f"across the tested surface.{conf_note} This report covers "
                         f"automated, black-box checks only; it is a starting point "
                         f"for remediation, not an exhaustive penetration test or "
                         f"load test.")

    logo_html = f'<img src="{logo_uri}" class="logo" alt="Vritra Lab">' if logo_uri else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Vritra Lab — Audit Report — {_e(report.target)}</title>
<style>
  :root {{
    --ink: #14120f;
    --paper: #faf8f4;
    --line: #ddd6c8;
    --accent: #c1121f;
    --muted: #6b6558;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--paper);
    color: var(--ink);
    font-family: 'IBM Plex Mono', 'Courier New', monospace;
    font-size: 14px;
    line-height: 1.6;
  }}
  .page {{ max-width: 880px; margin: 0 auto; padding: 0 28px 80px 28px; }}

  header.masthead {{
    display: flex;
    align-items: center;
    gap: 20px;
    padding: 40px 0 24px 0;
    border-bottom: 4px solid var(--ink);
    margin-bottom: 28px;
  }}
  .logo {{ width: 64px; height: 64px; object-fit: cover; border: 1px solid var(--ink); filter: grayscale(30%); }}
  .masthead-text h1 {{ margin: 0; font-size: 26px; letter-spacing: -0.01em; }}
  .masthead-text .tagline {{ margin: 4px 0 0 0; font-size: 13px; color: var(--muted); font-style: italic; }}

  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin-bottom: 24px;
    font-size: 12px;
  }}
  .meta-grid div {{ border: 1px solid var(--line); padding: 8px 10px; }}
  .meta-grid .label {{ color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; font-size: 10px; }}
  .meta-grid .value {{ font-weight: bold; margin-top: 2px; }}

  h2 {{ font-size: 19px; border-bottom: 2px solid var(--ink); padding-bottom: 6px; margin: 34px 0 14px 0; }}
  h3 {{ font-size: 15px; margin: 0; }}
  .muted {{ color: var(--muted); }}

  .callout {{
    border: 2px solid var(--accent);
    background: #fff5f0;
    padding: 18px 20px;
    margin: 20px 0;
  }}
  .callout-label {{ font-weight: bold; color: var(--accent); text-transform: uppercase; font-size: 12px; letter-spacing: 0.05em; margin-bottom: 10px; }}
  .callout ol {{ margin: 0 0 10px 18px; padding: 0; }}
  .callout li {{ margin-bottom: 6px; }}
  .callout-footer {{ font-style: italic; color: var(--muted); font-size: 12px; }}

  table.data-table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 20px; }}
  table.data-table th, table.data-table td {{ border: 1px solid var(--line); padding: 6px 8px; text-align: left; }}
  table.data-table th {{ background: #f0ece0; }}

  .sev-badge {{
    display: inline-block;
    color: #fff;
    font-size: 10px;
    font-weight: bold;
    letter-spacing: 0.04em;
    padding: 2px 7px;
    border-radius: 2px;
    text-transform: uppercase;
  }}
  .conf-tag {{
    display: inline-block;
    font-size: 10px;
    color: var(--muted);
    border: 1px solid var(--line);
    padding: 1px 6px;
    margin-left: 4px;
  }}

  .finding-card {{
    border: 1px solid var(--line);
    border-left: 5px solid var(--muted);
    padding: 16px 18px;
    margin-bottom: 16px;
    background: #fff;
    page-break-inside: avoid;
  }}
  .finding-card.sev-critical {{ border-left-color: #7b2ff7; }}
  .finding-card.sev-high {{ border-left-color: #c1121f; }}
  .finding-card.sev-medium {{ border-left-color: #e07b00; }}
  .finding-card.sev-low {{ border-left-color: #a68a00; }}
  .finding-card.sev-info {{ border-left-color: #5a5a5a; }}

  .finding-head {{ display: flex; align-items: center; gap: 10px; margin-bottom: 6px; flex-wrap: wrap; }}
  .finding-idx {{
    display: inline-flex; align-items: center; justify-content: center;
    width: 22px; height: 22px; border: 1px solid var(--ink);
    font-size: 11px; font-weight: bold; flex-shrink: 0;
  }}
  .finding-meta {{ font-size: 11px; color: var(--muted); margin-bottom: 10px; }}
  .finding-meta code {{ background: none; }}

  code {{ background: #f0ece0; padding: 1px 4px; font-size: 12px; }}
  .evidence {{ margin: 10px 0; }}
  .evidence-label {{ font-size: 10px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.05em; margin-bottom: 4px; }}
  pre {{
    background: #14120f; color: #e8e4d8; padding: 10px 12px;
    font-size: 11.5px; overflow-x: auto; white-space: pre-wrap; word-break: break-word;
    margin: 0;
  }}
  .recommendation {{ margin-top: 10px; }}

  footer.sig {{
    margin-top: 50px;
    padding-top: 20px;
    border-top: 4px solid var(--ink);
    text-align: center;
    font-size: 12px;
    color: var(--muted);
  }}
  footer.sig .brand {{ font-weight: bold; color: var(--ink); font-size: 14px; }}
  footer.sig .brand-tagline {{ font-style: italic; margin: 2px 0 10px 0; }}

  ul {{ margin: 6px 0; padding-left: 20px; }}
  li {{ margin-bottom: 4px; }}

  @media print {{
    body {{ background: #fff; }}
    .finding-card {{ break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="page">

  <header class="masthead">
    {logo_html}
    <div class="masthead-text">
      <h1>{_e(title)}</h1>
      <p class="tagline">{_e(tagline)}</p>
    </div>
  </header>

  <div class="meta-grid">
    <div><div class="label">Target</div><div class="value">{_e(report.target)}</div></div>
    <div><div class="label">Audit date</div><div class="value">{report.started_at.strftime('%Y-%m-%d')}</div></div>
    <div><div class="label">Duration</div><div class="value">{duration:.1f}s</div></div>
    <div><div class="label">Endpoints tested</div><div class="value">{len(report.endpoints_tested)}</div></div>
  </div>

  <h2>Executive Summary</h2>
  <p>{exec_summary}</p>

  <table class="data-table">
    <thead><tr><th>Severity</th><th>Security</th><th>Performance</th><th>Total</th></tr></thead>
    <tbody>{sev_rows}</tbody>
  </table>

  {priority_html}

  {bench_html}

  <h2>Methodology</h2>
  <p>This audit was performed using Vritra Lab's black-box audit tool, which runs a fixed set of checks against the target's live HTTP surface only. <strong>No source code, deployment configuration, or infrastructure access was used or required</strong> &mdash; every finding is derived purely from requests and responses. Checks run:</p>
  <ul>{checks_html}</ul>
  <p><strong>Endpoints in scope for this run:</strong></p>
  <ul>{endpoints_html}</ul>

  {security_html}

  {performance_html}

  <h2>Next Steps</h2>
  <p>This report is a standalone deliverable &mdash; you're free to hand it to your own engineering team as-is. If you'd like Vritra Lab to implement the fixes above, that's a separate, independently scoped engagement priced off these findings.</p>

  <footer class="sig">
    <div class="brand">Vritra Lab</div>
    <div class="brand-tagline">Every stack has a weak point. We find yours.</div>
    <div>Generated by Vritra Lab's black-box audit tool. Automated checks complement, but do not replace, manual review for business-logic, authorization-boundary, and architecture-level issues.</div>
  </footer>

</div>
</body>
</html>
"""


def render_pdf(report: AuditReport, out_path: str, logo_path: str | None = None,
                title: str = "Vritra Lab — Black-Box Audit Report",
                tagline: str = "Every stack has a weak point. We find yours.") -> None:
    """Renders straight to PDF via WeasyPrint (HTML/CSS -> PDF, no manual
    layout code needed — reuses the exact same branded template)."""
    from weasyprint import HTML
    html_str = render_html(report, logo_path=logo_path, title=title, tagline=tagline)
    HTML(string=html_str).write_pdf(out_path)
