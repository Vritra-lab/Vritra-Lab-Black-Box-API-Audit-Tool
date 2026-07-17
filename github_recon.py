"""
Leaked credential / secret search via GitHub's public code search.

Only queries GitHub's own public search API — never touches the target's
infrastructure. This is a standard, widely-used OSINT technique: employees
routinely commit .env files, hardcoded API keys, or internal URLs to
public repos, and it's one of the highest-value findings a free recon
report can surface because it's concrete, easy to explain, and often
directly actionable (rotate this key).
"""
from __future__ import annotations
import requests
from models import Finding, Severity

TIMEOUT = 15

SEARCH_QUERIES = [
    '"{domain}" password',
    '"{domain}" api_key',
    '"{domain}" secret',
    '"{domain}" "BEGIN PRIVATE KEY"',
    '"{domain}" apikey',
]


def check_github_leaks(domain: str, github_token: str = "") -> list[Finding]:
    findings: list[Finding] = []
    headers = {"Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    for q_template in SEARCH_QUERIES:
        query = q_template.format(domain=domain)
        try:
            r = requests.get(
                "https://api.github.com/search/code",
                params={"q": query, "per_page": 5},
                headers=headers, timeout=TIMEOUT,
            )
        except requests.RequestException:
            continue

        if r.status_code == 403:
            findings.append(Finding(
                check_id="OSINT-GH-RATELIMIT",
                title="GitHub code search rate-limited",
                severity=Severity.INFO,
                endpoint="github.com code search",
                description="GitHub's search API rate-limited this scan "
                             "(unauthenticated requests are limited to "
                             "10/minute). Pass --github-token for a "
                             "personal access token to raise this to "
                             "30/minute and get more reliable results.",
                evidence=f"HTTP 403 on query: {query}",
                recommendation="Re-run with --github-token, or wait and "
                               "retry.",
                category="security",
                confidence="informational",
            ))
            break

        if r.status_code != 200:
            continue

        try:
            data = r.json()
        except ValueError:
            continue

        total = data.get("total_count", 0)
        if total > 0:
            items = data.get("items", [])[:5]
            evidence_lines = [
                f"{it.get('repository', {}).get('full_name', '?')}: {it.get('path', '?')}"
                for it in items
            ]
            findings.append(Finding(
                check_id="OSINT-GH-LEAK",
                title=f"Possible secret exposure on GitHub (query: {q_template.format(domain=domain)})",
                severity=Severity.HIGH,
                endpoint=f"github.com code search: {query}",
                description="Public GitHub code search returned results "
                             "matching this domain alongside "
                             "secret-shaped keywords. This does NOT "
                             "confirm a real credential was leaked — each "
                             "result needs manual review — but this is a "
                             "genuinely common finding: employees "
                             "committing .env files, hardcoded API keys, "
                             "or internal URLs to public repositories.",
                evidence=f"{total} result(s) found. Top matches:\n" + "\n".join(evidence_lines),
                recommendation="Manually review each match. If a real "
                               "credential is confirmed, rotate it "
                               "immediately and add secret-scanning "
                               "(GitHub's own secret scanning, or "
                               "gitleaks/trufflehog in CI) to catch this "
                               "going forward.",
                category="security",
                confidence="likely",
            ))

    return findings
