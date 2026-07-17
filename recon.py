#!/usr/bin/env python3
"""
Vritra Recon — free public-source reconnaissance tool.

Unlike audit.py (which sends traffic directly at a target and requires
authorization), everything in this tool queries PUBLIC, THIRD-PARTY data
sources: certificate transparency logs, public DNS, GitHub's public code
search, and public cloud storage endpoints (checking bucket existence,
which is inherent, public HTTP behavior — not the target's own
infrastructure). Nothing here is sent to the target's own servers, so
there is no authorization gate — this is safe to run against any company
domain, which is exactly what makes it useful as a pre-engagement
lead-generation tool: hand a prospect a free report on what's already
public about them, then offer the paid audit.py engagement for anything
that needs to actually touch their live systems.

Usage:
  python3 recon.py --domain example.com --out recon-report.md
  python3 recon.py --domain example.com --github-token ghp_xxx --format pdf --out recon-report.pdf
"""
import argparse
import sys
from datetime import datetime, timezone

from subdomain_recon import check_subdomains
from dns_recon import check_email_security
from github_recon import check_github_leaks
from bucket_recon import check_cloud_storage
from models import AuditReport
from report import render_markdown
from report_html import render_html, render_pdf

ALL_RECON_CHECKS = ["subdomains", "email_security", "github_leaks", "cloud_storage"]

RECON_TITLE = "Vritra Recon — Public Attack Surface Report"
RECON_SUBTITLE = ("_Everything in this report comes from public, third-party sources — "
                   "certificate transparency logs, public DNS, GitHub's public code "
                   "search, and cloud storage existence checks. Nothing here was sent "
                   "to your own infrastructure; this is what's already visible to "
                   "anyone who looks._")
RECON_TAGLINE = "Here's what's already public about you."


def parse_args():
    p = argparse.ArgumentParser(
        description="Vritra Recon — free public-source attack surface report."
    )
    p.add_argument("--domain", required=True, help="Domain to research (e.g. example.com)")
    p.add_argument("--company-slug", default="", help="Company name for cloud bucket guessing (default: derived from domain)")
    p.add_argument("--github-token", default="", help="GitHub personal access token, raises search rate limit from 10/min to 30/min")
    p.add_argument("--skip", default="", help="Comma-separated checks to skip: " + ", ".join(ALL_RECON_CHECKS))
    p.add_argument("--out", default="vritra-recon-report.md", help="Output report path")
    p.add_argument("--format", choices=["md", "html", "pdf"], default="md")
    p.add_argument("--logo", default="", help="Path to a logo image to embed in html/pdf reports")
    return p.parse_args()


def main():
    args = parse_args()
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    domain = args.domain.strip().lower()
    company_slug = (args.company_slug or domain.split(".")[0]).strip().lower()

    print(f"[vritra-recon] Researching {domain} using public sources only "
          f"(certificate transparency, DNS, GitHub, cloud storage)...")
    print("[vritra-recon] No requests are sent to the target's own infrastructure.\n")

    started = datetime.now(timezone.utc)
    findings = []
    checks_run = []
    sources_queried = []

    if "subdomains" not in skip:
        print("[vritra-recon] Querying certificate transparency logs (crt.sh)...")
        checks_run.append("subdomains")
        sources_queried.append("crt.sh certificate transparency logs")
        findings += check_subdomains(domain)

    if "email_security" not in skip:
        print("[vritra-recon] Checking SPF/DMARC records...")
        checks_run.append("email_security")
        sources_queried.append("Public DNS (SPF/DMARC TXT records)")
        findings += check_email_security(domain)

    if "github_leaks" not in skip:
        print("[vritra-recon] Searching GitHub for leaked secrets referencing this domain...")
        checks_run.append("github_leaks")
        sources_queried.append("GitHub public code search")
        findings += check_github_leaks(domain, github_token=args.github_token)

    if "cloud_storage" not in skip:
        print(f"[vritra-recon] Checking for public S3/GCS buckets matching '{company_slug}'...")
        checks_run.append("cloud_storage")
        sources_queried.append("AWS S3 / Google Cloud Storage (public endpoints)")
        findings += check_cloud_storage(company_slug)

    finished = datetime.now(timezone.utc)

    report = AuditReport(
        target=domain,
        started_at=started,
        finished_at=finished,
        findings=findings,
        endpoints_tested=sources_queried,
        checks_run=checks_run,
        benchmarks=[],
    )

    out_path = args.out
    if args.format != "md" and out_path == "vritra-recon-report.md":
        out_path = f"vritra-recon-report.{args.format}"

    logo_path = args.logo or None
    if args.format == "md":
        content = render_markdown(report, title=RECON_TITLE, subtitle=RECON_SUBTITLE)
        with open(out_path, "w") as f:
            f.write(content)
    elif args.format == "html":
        content = render_html(report, logo_path=logo_path, title=RECON_TITLE, tagline=RECON_TAGLINE)
        with open(out_path, "w") as f:
            f.write(content)
    elif args.format == "pdf":
        render_pdf(report, out_path, logo_path=logo_path, title=RECON_TITLE, tagline=RECON_TAGLINE)

    counts = report.severity_counts()
    confirmed = len([f for f in findings if f.confidence == "confirmed"])
    likely = len(findings) - confirmed
    print(f"\n[vritra-recon] Done in {(finished - started).total_seconds():.1f}s. "
          f"{len(findings)} finding(s) ({confirmed} confirmed, {likely} likely) — "
          f"CRITICAL:{counts.get(4,0)} HIGH:{counts.get(3,0)} "
          f"MEDIUM:{counts.get(2,0)} LOW:{counts.get(1,0)} INFO:{counts.get(0,0)}")
    print(f"[vritra-recon] Report ({args.format}) written to {out_path}")


if __name__ == "__main__":
    main()
