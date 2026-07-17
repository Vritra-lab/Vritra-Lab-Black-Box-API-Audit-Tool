"""Renders an AuditReport into a Vritra Lab-formatted Markdown report,
covering both security and performance findings plus raw benchmark data."""
from models import AuditReport, Severity

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

CHECK_DESCRIPTIONS = {
    "https_enforced": "HTTPS enforcement — confirms the API is not served over unencrypted HTTP.",
    "security_headers": "Security headers — checks for HSTS, CSP, X-Content-Type-Options, X-Frame-Options, and CORS misconfiguration.",
    "exposed_debug_paths": "Exposed paths — checks common debug/docs/config paths for unauthenticated public exposure.",
    "unauthenticated_access": "Access control — confirms endpoints expected to require auth actually reject unauthenticated requests.",
    "verbose_errors": "Error handling — checks whether nonexistent routes leak stack traces or internal details.",
    "rate_limiting": "Rate limiting — sends a burst of requests to check for throttling and rate-limit headers.",
    "http_methods": "HTTP methods — checks for unnecessary legacy methods (TRACE/TRACK/CONNECT).",
    "latency": "Latency — sequential baseline response time (p50/p95/max) from the client's perspective.",
    "concurrency": "Concurrency — bounded concurrent request burst, checking for error-rate and latency degradation under load.",
    "compression": "Compression — checks whether responses are compressed (gzip/br) when the client supports it.",
    "caching_headers": "Caching — checks for Cache-Control/ETag/Last-Modified on GET endpoints.",
    "payload_size": "Payload size — flags unusually large response bodies that may indicate over-fetching.",
    "cookie_flags": "Cookie flags — checks Set-Cookie headers for Secure/HttpOnly/SameSite.",
    "tls": "TLS/certificate — inspects protocol version, self-signed status, and expiry via a real TLS handshake.",
    "open_redirect": "Open redirect — checks common redirect parameters for unsanitized external redirects.",
    "reflected_input": "Reflected input — checks whether a benign marker is reflected unescaped in HTML responses.",
    "graphql_introspection": "GraphQL introspection — checks whether the schema is exposed via a standard introspection query.",
    "jwt_structure": "JWT structure — decodes a supplied token (no signature verification) to check alg, expiry, and sensitive claims.",
    "ttfb_breakdown": "TTFB breakdown — splits latency into time-to-first-byte vs. transfer time to localize the bottleneck.",
    "auth_bypass": "Auth bypass — tries path mutations, spoofable headers, and method variations against endpoints that correctly reject plain unauthenticated requests.",
    "idor": "IDOR — walks IDs adjacent to an authorized resource with the same token to check whether ownership is enforced.",
    "mass_assignment": "Mass assignment (writes data, opt-in only) — sends real requests with unauthorized privilege fields to check whether the server accepts them.",
}


def select_priority_findings(report: AuditReport, n: int = 3) -> list:
    """Picks the N findings most worth fixing first: highest severity,
    confirmed (not just heuristic) preferred, security ahead of performance
    on ties since exploitable issues generally outrank slow endpoints."""
    def sort_key(f):
        return (
            -f.severity,
            0 if f.confidence == "confirmed" else 1,
            0 if f.category == "security" else 1,
        )
    return sorted(report.findings, key=sort_key)[:n]


def render_markdown(report: AuditReport, title: str = "Vritra Lab — Black-Box API Audit Report",
                     subtitle: str = ("_Performance and security findings derived entirely from "
                                       "the wire — no source code or deployment access required. "
                                       "Applicable regardless of the implementation language "
                                       "(Go, Node, Java, Rust, or otherwise) since every check "
                                       "operates purely against the live HTTP surface._")) -> str:
    counts = report.severity_counts()
    duration = (report.finished_at - report.started_at).total_seconds()

    sec_findings = [f for f in report.findings if f.category == "security"]
    perf_findings = [f for f in report.findings if f.category == "performance"]

    lines = []
    lines.append(f"# {title}")
    lines.append("")
    lines.append(subtitle)
    lines.append("")
    lines.append(f"**Target:** {report.target}  ")
    lines.append(f"**Audit date:** {report.started_at.strftime('%Y-%m-%d')}  ")
    lines.append(f"**Duration:** {duration:.1f}s  ")
    lines.append(f"**Checks run:** {len(report.checks_run)}  ")
    lines.append(f"**Endpoints tested:** {len(report.endpoints_tested)}")
    lines.append("")
    lines.append("---")
    lines.append("")

    lines.append("## Executive Summary")
    lines.append("")
    total = len(report.findings)
    if total == 0:
        lines.append("No issues were identified by the automated checks run during "
                      "this audit. This does not guarantee the absence of "
                      "vulnerabilities or performance problems outside this "
                      "tool's scope — see **Methodology** below for what was "
                      "and was not tested.")
    else:
        crit = counts[Severity.CRITICAL]
        high = counts[Severity.HIGH]
        headline = []
        if crit:
            headline.append(f"**{crit} critical**")
        if high:
            headline.append(f"**{high} high**")
        sev_str = " and ".join(headline) if headline else "no critical or high"
        confirmed = len([f for f in report.findings if f.confidence == "confirmed"])
        likely = total - confirmed
        confidence_note = (f" Of these, **{confirmed}** are directly confirmed by "
                            f"observed behavior and **{likely}** are heuristic "
                            f"('likely') and worth a quick manual check before "
                            f"acting on them." if likely else "")
        lines.append(f"This audit identified **{total} finding(s)** — "
                      f"**{len(sec_findings)} security**, "
                      f"**{len(perf_findings)} performance** — across the "
                      f"tested surface, including {sev_str} severity "
                      f"issue(s) overall.{confidence_note} Findings are "
                      f"detailed below, ranked by severity, each with "
                      f"reproduction evidence and a recommended remediation "
                      f"path. This report covers automated, black-box "
                      f"checks only; it is a starting point for "
                      f"remediation, not an exhaustive penetration test or "
                      f"load test.")
    lines.append("")

    lines.append("### Findings by severity")
    lines.append("")
    lines.append("| Severity | Security | Performance | Total |")
    lines.append("|---|---|---|---|")
    for sev in SEVERITY_ORDER:
        s_count = len([f for f in sec_findings if f.severity == sev])
        p_count = len([f for f in perf_findings if f.severity == sev])
        if s_count + p_count > 0:
            lines.append(f"| {sev.badge()} | {s_count} | {p_count} | {s_count + p_count} |")
    lines.append("")

    if total > 0:
        priority = select_priority_findings(report, n=3)
        lines.append("> **If you fix nothing else, fix these first:**")
        lines.append(">")
        for i, f in enumerate(priority, 1):
            lines.append(f"> {i}. **{f.title}** ({f.severity.badge()}) — `{f.endpoint}`")
        lines.append(">")
        lines.append("> Every stack has a weak point. These are yours, ranked by what actually matters.")
        lines.append("")

    lines.append("---")
    lines.append("")

    if report.benchmarks:
        lines.append("## Performance Benchmarks")
        lines.append("")
        lines.append("Raw latency measurements, independent of whether they "
                      "crossed a severity threshold — useful as a baseline "
                      "for tracking regressions over time.")
        lines.append("")
        lines.append("| Endpoint | Scenario | n | p50 (ms) | p95 (ms) | max (ms) | error rate |")
        lines.append("|---|---|---|---|---|---|---|")
        for b in report.benchmarks:
            lines.append(f"| `{b.endpoint}` | {b.label} | {b.n} | {b.p50_ms:.0f} | "
                          f"{b.p95_ms:.0f} | {b.max_ms:.0f} | {b.error_rate*100:.0f}% |")
        lines.append("")
        lines.append("---")
        lines.append("")

    lines.append("## Methodology")
    lines.append("")
    lines.append("This audit was performed using Vritra Lab's black-box audit "
                  "tool, which runs a fixed set of checks against the target's "
                  "live HTTP surface only. **No source code, deployment "
                  "configuration, or infrastructure access was used or "
                  "required** — every finding below is derived purely from "
                  "requests and responses, which is why this approach works "
                  "identically regardless of implementation language or "
                  "stack. Security checks are passive and non-destructive "
                  "(no exploitation, injection, or credential guessing). "
                  "Performance checks send a bounded burst of concurrent "
                  "requests to characterize behavior under load — not a "
                  "sustained load test. Checks run:")
    lines.append("")
    for c in report.checks_run:
        lines.append(f"- **{c}** — {CHECK_DESCRIPTIONS.get(c, '')}")
    lines.append("")
    lines.append("**Endpoints in scope for this run:**")
    lines.append("")
    for ep in report.endpoints_tested:
        lines.append(f"- `{ep}`")
    lines.append("")
    lines.append("---")
    lines.append("")

    for category, cat_findings, heading in [
        ("security", sec_findings, "## Security Findings"),
        ("performance", perf_findings, "## Performance Findings"),
    ]:
        lines.append(heading)
        lines.append("")
        if not cat_findings:
            lines.append("_No findings in this category._")
            lines.append("")
            continue
        idx = 1
        for sev in SEVERITY_ORDER:
            sev_findings = [f for f in cat_findings if f.severity == sev]
            for f in sev_findings:
                lines.append(f"### {idx}. {f.title}")
                lines.append("")
                lines.append(f"**Severity:** {f.severity.badge()}  ")
                lines.append(f"**Confidence:** {f.confidence}  ")
                lines.append(f"**Check ID:** `{f.check_id}`  ")
                lines.append(f"**Endpoint:** `{f.endpoint}`")
                lines.append("")
                lines.append(f"**Description:**  {f.description}")
                lines.append("")
                lines.append(f"**Evidence:**")
                lines.append("```")
                lines.append(f.evidence)
                lines.append("```")
                lines.append("")
                lines.append(f"**Recommendation:**  {f.recommendation}")
                lines.append("")
                lines.append("---")
                lines.append("")
                idx += 1

    lines.append("## Next Steps")
    lines.append("")
    lines.append("This report is a standalone deliverable — you're free to hand it "
                  "to your own engineering team as-is. If you'd like Vritra Lab to "
                  "implement the fixes above, that's a separate, independently "
                  "scoped engagement priced off these findings.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("**Vritra Lab** — *Every stack has a weak point. We find yours.*  ")
    lines.append("*Generated by Vritra Lab's black-box audit tool. Automated "
                  "checks complement, but do not replace, manual review for "
                  "business-logic, authorization-boundary, and "
                  "architecture-level issues that require reading the actual "
                  "codebase.*")

    return "\n".join(lines)
