"""
Email/DNS security posture via public DNS records — SPF and DMARC.

DNS records are public by design (that's what DNS is). Querying them
touches only public DNS infrastructure, never the target's own servers.
Missing/weak SPF and DMARC are extremely common and directly enable
domain spoofing for phishing — a very concrete, easy-to-explain finding
for a non-technical stakeholder.
"""
from __future__ import annotations
from models import Finding, Severity

TIMEOUT = 8


def _resolve_txt(name: str) -> list[str]:
    import dns.resolver
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=TIMEOUT)
        return ["".join(r.decode() if isinstance(r, bytes) else r for r in rec.strings) for rec in answers]
    except Exception:
        return []


def check_email_security(domain: str) -> list[Finding]:
    findings: list[Finding] = []

    txts = _resolve_txt(domain)
    spf_records = [t for t in txts if t.lower().startswith("v=spf1")]

    if not spf_records:
        findings.append(Finding(
            check_id="OSINT-SPF-MISSING",
            title="No SPF record found",
            severity=Severity.MEDIUM,
            endpoint=domain,
            description="No SPF (Sender Policy Framework) TXT record was "
                         "found for this domain. Without SPF, receiving "
                         "mail servers have no way to verify that mail "
                         "claiming to be from this domain actually "
                         "originated from an authorized server — making "
                         "the domain easier to spoof in phishing.",
            evidence=f"No 'v=spf1' TXT record found for {domain}",
            recommendation="Publish an SPF record listing all servers "
                           "authorized to send mail for this domain, "
                           "ending in '-all' (hard fail) once all "
                           "legitimate senders are accounted for.",
            category="security",
            confidence="confirmed",
        ))
    else:
        spf = spf_records[0]
        if not (spf.rstrip().endswith("-all") or spf.rstrip().endswith("~all")):
            findings.append(Finding(
                check_id="OSINT-SPF-WEAK",
                title="SPF record present but has no fail qualifier",
                severity=Severity.LOW,
                endpoint=domain,
                description="An SPF record exists but doesn't end in "
                             "'-all' or '~all', meaning it doesn't clearly "
                             "instruct receiving servers what to do with "
                             "mail from unauthorized senders.",
                evidence=f"SPF record: {spf}",
                recommendation="End the SPF record with '-all' (hard fail, "
                               "recommended) or at minimum '~all' (soft "
                               "fail) once all legitimate senders are "
                               "confirmed and included.",
                category="security",
                confidence="confirmed",
            ))

    dmarc_txts = _resolve_txt(f"_dmarc.{domain}")
    dmarc_records = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]

    if not dmarc_records:
        findings.append(Finding(
            check_id="OSINT-DMARC-MISSING",
            title="No DMARC record found",
            severity=Severity.HIGH,
            endpoint=domain,
            description="No DMARC record was found. DMARC tells "
                         "receiving mail servers what to do with mail "
                         "that fails SPF/DKIM checks, and — critically — "
                         "gives the domain owner visibility into who is "
                         "sending mail as their domain. Without it, "
                         "spoofed mail impersonating this company is "
                         "significantly easier to pull off and harder to "
                         "detect.",
            evidence=f"No 'v=DMARC1' TXT record found at _dmarc.{domain}",
            recommendation="Publish a DMARC record, starting with "
                           "'p=none' to monitor without affecting "
                           "delivery, then move to 'p=quarantine' or "
                           "'p=reject' once legitimate senders are fully "
                           "accounted for.",
            category="security",
            confidence="confirmed",
        ))
    else:
        dmarc = dmarc_records[0]
        if "p=none" in dmarc.lower():
            findings.append(Finding(
                check_id="OSINT-DMARC-MONITOR-ONLY",
                title="DMARC policy set to monitor-only (p=none)",
                severity=Severity.MEDIUM,
                endpoint=domain,
                description="A DMARC record exists but its policy is "
                             "'none', meaning failing mail is still "
                             "delivered — DMARC is only collecting "
                             "reports, not actually blocking spoofed mail.",
                evidence=f"DMARC record: {dmarc}",
                recommendation="Once report data confirms all legitimate "
                               "senders are properly authenticated, move "
                               "the policy to 'p=quarantine' and "
                               "eventually 'p=reject'.",
                category="security",
                confidence="confirmed",
            ))

    return findings
