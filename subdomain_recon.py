"""
Subdomain discovery via certificate transparency logs (crt.sh).

Every publicly-trusted TLS certificate ever issued is logged in public CT
logs — this is a transparency mechanism the CA/Browser Forum requires, not
a vulnerability. Querying crt.sh only reads that public log; nothing is
sent to the target's own infrastructure. This is one of the highest-value,
lowest-risk OSINT techniques that exists: companies routinely forget which
subdomains they've issued certificates for.
"""
from __future__ import annotations
import requests
from models import Finding, Severity

TIMEOUT = 15

INTERESTING_KEYWORDS = [
    "dev", "staging", "stage", "test", "qa", "uat", "admin", "internal",
    "old", "backup", "vpn", "jenkins", "grafana", "kibana", "jira",
    "confluence", "sandbox", "demo", "beta", "preprod", "corp", "intranet",
]


def check_subdomains(domain: str) -> list[Finding]:
    findings: list[Finding] = []
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = requests.get(url, timeout=TIMEOUT)
        data = r.json()
    except (requests.RequestException, ValueError) as e:
        return [Finding(
            check_id="OSINT-SUBDOMAINS-ERR",
            title="Could not query certificate transparency logs",
            severity=Severity.INFO,
            endpoint=domain,
            description="The crt.sh query failed or returned unparseable data.",
            evidence=str(e),
            recommendation="Retry, or query crt.sh manually for this domain.",
            category="security",
            confidence="informational",
        )]

    names = set()
    for entry in data:
        for n in str(entry.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n and domain in n:
                names.add(n)
    names.discard(domain)

    if not names:
        return []

    interesting = sorted(n for n in names if any(k in n for k in INTERESTING_KEYWORDS))
    all_sorted = sorted(names)
    shown = all_sorted[:60]
    evidence = "\n".join(shown)
    if len(all_sorted) > 60:
        evidence += f"\n...and {len(all_sorted) - 60} more"

    findings.append(Finding(
        check_id="OSINT-SUBDOMAINS",
        title=f"{len(names)} subdomain(s) discovered via certificate transparency logs",
        severity=Severity.INFO,
        endpoint=domain,
        description="Public certificate transparency logs (crt.sh) reveal "
                     "every subdomain a publicly-trusted certificate has "
                     "ever been issued for, including ones no longer in "
                     "active use or never intended to be public knowledge.",
        evidence=evidence,
        recommendation="Cross-check this list against your own asset "
                       "inventory. Anything unexpected is worth "
                       "investigating — a forgotten subdomain is a common "
                       "way to discover forgotten infrastructure.",
        category="security",
        confidence="confirmed",
    ))

    if interesting:
        findings.append(Finding(
            check_id="OSINT-SUBDOMAINS-INTERESTING",
            title=f"{len(interesting)} subdomain(s) with sensitive-sounding names",
            severity=Severity.MEDIUM,
            endpoint=domain,
            description="Subdomains containing words like 'dev', "
                         "'staging', 'admin', or 'internal' are frequently "
                         "forgotten, run older/less-hardened software than "
                         "production, and are a common initial foothold "
                         "for an attacker mapping an organization's attack "
                         "surface.",
            evidence="\n".join(interesting),
            recommendation="Review each of these individually — confirm "
                           "they're intentionally exposed, properly "
                           "authenticated, and not running outdated "
                           "software. Consider whether any should be moved "
                           "behind a VPN or internal network entirely.",
            category="security",
            confidence="likely",
        ))

    return findings
