#!/usr/bin/env python3
"""
Vritra Lab — Black-Box API Audit Tool (v0.2)

Runs passive security checks, bounded performance checks, and TLS
inspection against an API, and produces a Markdown report in Vritra Lab's
audit format. Everything is derived from the wire — no source code or
deploy access needed, works the same regardless of implementation language.

IMPORTANT: Only run this against systems you own or are explicitly authorized
to test. This tool does not perform exploitation, brute forcing, or injection
attacks — but even passive scanning against systems you don't control may
violate terms of service or law.

Usage:
  # hand-list which endpoints should require auth
  python3 audit.py --url https://api.example.com \\
      --protected https://api.example.com/admin,https://api.example.com/users/me \\
      --out report.md

  # or let an OpenAPI spec tell you which endpoints should require auth
  python3 audit.py --url https://api.example.com \\
      --spec https://api.example.com/openapi.json \\
      --out report.md

  python3 audit.py --url https://api.example.com --skip rate_limiting --out report.md
"""
import utils.http_session
import utils.transport
import utils.session
import argparse
import json
import sys
from datetime import datetime, timezone

from checks import run_all_checks, check_cookie_flags, ALL_CHECKS, _session
from perf_checks import run_all_perf_checks, ALL_PERF_CHECKS
from tls_checks import check_tls
from jwt_checks import check_jwt_structure
from access_control_checks import check_auth_bypass, check_idor
from mass_assignment_check import check_mass_assignment, MARKER as MASS_ASSIGN_MARKER
from models import AuditReport
from report import render_markdown
from report_html import render_html, render_pdf

ALL_AVAILABLE_CHECKS = ALL_CHECKS + ALL_PERF_CHECKS + [
    "tls", "jwt_structure", "auth_bypass", "idor", "mass_assignment (opt-in only)"
]


def parse_args():
    p = argparse.ArgumentParser(
        description="Vritra Lab black-box API audit tool — security, performance, and TLS."
    )
    p.add_argument("--url", required=True, help="Base URL of the API to audit (e.g. https://api.example.com)")
    p.add_argument("--protected", default="", help="Comma-separated list of endpoints expected to require auth")
    p.add_argument("--spec", default="", help="Path or URL to an OpenAPI/Swagger spec — auto-discovers endpoints and which ones declare auth requirements, instead of hand-listing --protected")
    p.add_argument("--auth-token", default="", help="A bearer/JWT token to structurally analyze (alg, expiry, sensitive claims) — decoded locally, never sent anywhere, never signature-verified")
    p.add_argument("--out", default="vritra-audit-report.md", help="Output report path")
    p.add_argument("--format", choices=["md", "html", "pdf"], default="md",
                    help="Report format. 'html' and 'pdf' are branded, client-ready deliverables; 'md' is the plain-text version.")
    p.add_argument("--logo", default="", help="Path to a logo image to embed in html/pdf reports")
    p.add_argument("--burst", type=int, default=20, help="Requests for the rate-limit check / concurrency level for the load check")
    p.add_argument("--skip", default="", help="Comma-separated check names to skip: " + ", ".join(ALL_AVAILABLE_CHECKS))
    p.add_argument("--security-only", action="store_true", help="Run only security checks, skip performance checks")
    p.add_argument("--perf-only", action="store_true", help="Run only performance checks, skip security checks")
    p.add_argument("--max-spec-endpoints", type=int, default=25, help="Cap on how many spec-discovered endpoints to actually test (keeps scope bounded)")
    p.add_argument("--idor-probe", default="", help="A real, working endpoint URL containing a numeric ID your --auth-token is authorized to access (e.g. https://api.example.com/orders/1042) — tests nearby IDs with the same token, read-only")
    p.add_argument("--idor-spread", type=int, default=2, help="How many IDs above/below --idor-probe's ID to test")

    write_group = p.add_argument_group(
        "mass assignment (WRITES DATA — separate opt-in required)",
        "Sends real POST/PUT/PATCH requests. Only use against a system where "
        "creating/modifying test data is acceptable, ideally a staging environment."
    )
    write_group.add_argument("--mass-assignment-url", default="", help="Endpoint to test (e.g. https://api.example.com/users)")
    write_group.add_argument("--mass-assignment-method", default="POST", choices=["POST", "PUT", "PATCH"])
    write_group.add_argument("--mass-assignment-payload", default="", help="JSON string of the legitimate base payload, e.g. '{\"name\":\"test\"}'")
    write_group.add_argument("--i-understand-this-writes-data", action="store_true",
                              help="Required in addition to --mass-assignment-url to actually run the mass assignment check")

    p.add_argument("-y", "--yes", action="store_true", help="Skip the authorization confirmation prompt")
    return p.parse_args()


def confirm_authorization(url: str) -> bool:
    print(f"\nYou are about to run audit checks against:\n  {url}\n")
    print("This tool performs passive, non-destructive checks (header inspection,")
    print("unauthenticated request checks, request bursts for rate-limit/concurrency")
    print("testing, TLS certificate inspection).")
    print("Only proceed if you own this system or have explicit written authorization")
    print("to test it. Unauthorized scanning may violate terms of service or law.\n")
    resp = input("Type 'yes' to confirm you are authorized to test this target: ").strip().lower()
    return resp == "yes"


def resolve_protected_endpoints(args) -> tuple[list[str], list[str]]:
    """Returns (protected_endpoints, notes) — notes are printed to stdout
    so the person running this understands where the endpoint list came
    from (hand-listed vs. spec-derived vs. both)."""
    protected = [e.strip() for e in args.protected.split(",") if e.strip()]
    notes = []

    if args.spec:
        try:
            from endpoint_discovery import discover_endpoints, summarize
            endpoints = discover_endpoints(args.spec)
            notes.append(f"[spec] {summarize(endpoints)}")
            auth_endpoints = [e for e in endpoints if e.requires_auth]
            if len(auth_endpoints) > args.max_spec_endpoints:
                notes.append(f"[spec] capping to first {args.max_spec_endpoints} "
                              f"auth-required endpoints (of {len(auth_endpoints)}) "
                              f"— raise --max-spec-endpoints to test more")
                auth_endpoints = auth_endpoints[:args.max_spec_endpoints]
            spec_protected = [e.full_url(args.url) for e in auth_endpoints]
            protected = list(dict.fromkeys(protected + spec_protected))
        except Exception as e:
            notes.append(f"[spec] failed to parse spec: {e}")

    return protected, notes


def main():
    args = parse_args()

    if not args.yes and not confirm_authorization(args.url):
        print("Aborted: authorization not confirmed.")
        sys.exit(1)

    protected, spec_notes = resolve_protected_endpoints(args)
    for n in spec_notes:
        print(f"[vritra-audit] {n}")

    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    run_security = not args.perf_only
    run_perf = not args.security_only

    started = datetime.now(timezone.utc)
    print(f"[vritra-audit] Starting black-box audit of {args.url} "
          f"({len(protected)} endpoint(s) checked for auth enforcement) ...")

    findings = []
    benchmarks = []
    checks_run = []
    sess = _session()

    if run_security:
        sec_checks_run = [c for c in ALL_CHECKS if c not in skip]
        checks_run += sec_checks_run
        findings += run_all_checks(args.url, protected_endpoints=protected, burst=args.burst)
        if "tls" not in skip:
            checks_run.append("tls")
            findings += check_tls(args.url)
        if args.auth_token and "jwt_structure" not in skip:
            checks_run.append("jwt_structure")
            findings += check_jwt_structure(args.auth_token, endpoint=args.url)
        if "auth_bypass" not in skip and protected:
            checks_run.append("auth_bypass")
            for ep in protected:
                findings += check_auth_bypass(ep, sess)
        if args.idor_probe and "idor" not in skip:
            checks_run.append("idor")
            findings += check_idor(args.idor_probe, args.auth_token, sess, spread=args.idor_spread)

    if run_perf:
        perf_checks_run = [c for c in ALL_PERF_CHECKS if c not in skip]
        checks_run += perf_checks_run
        perf_findings, perf_benchmarks = run_all_perf_checks(args.url, sess, concurrency=args.burst)
        findings += perf_findings
        benchmarks += perf_benchmarks

    if args.mass_assignment_url:
        if not args.i_understand_this_writes_data:
            print("\n[vritra-audit] --mass-assignment-url was set but "
                  "--i-understand-this-writes-data was not. Skipping mass "
                  "assignment check — this check sends real POST/PUT/PATCH "
                  "requests and creates/modifies data on the target.")
        else:
            print(f"\nMass assignment check will send real {args.mass_assignment_method} "
                  f"requests to:\n  {args.mass_assignment_url}\n")
            print("This WRITES DATA to the target. Test records are tagged with "
                  f"'{MASS_ASSIGN_MARKER}' for cleanup, but "
                  "this is still a real write, not a simulation.\n")
            confirm = "yes" if args.yes else input(
                "Type 'yes' to confirm you are authorized to write test data "
                "to this endpoint: ").strip().lower()
            if confirm == "yes":
                try:
                    base_payload = json.loads(args.mass_assignment_payload) if args.mass_assignment_payload else {}
                except json.JSONDecodeError as e:
                    print(f"[vritra-audit] invalid --mass-assignment-payload JSON: {e}")
                    base_payload = None
                if base_payload is not None:
                    checks_run.append("mass_assignment")
                    findings += check_mass_assignment(
                        args.mass_assignment_url, args.mass_assignment_method,
                        base_payload, sess, token=args.auth_token,
                    )
            else:
                print("[vritra-audit] Mass assignment check not confirmed — skipping.")

    finished = datetime.now(timezone.utc)

    endpoints_tested = list(dict.fromkeys([args.url] + protected))
    audit_report = AuditReport(
        target=args.url,
        started_at=started,
        finished_at=finished,
        findings=findings,
        endpoints_tested=endpoints_tested,
        checks_run=checks_run,
        benchmarks=benchmarks,
    )

    out_path = args.out
    if args.format != "md" and out_path == "vritra-audit-report.md":
        out_path = f"vritra-audit-report.{args.format}"

    logo_path = args.logo or None
    if args.format == "md":
        content = render_markdown(audit_report)
        with open(out_path, "w") as f:
            f.write(content)
    elif args.format == "html":
        content = render_html(audit_report, logo_path=logo_path)
        with open(out_path, "w") as f:
            f.write(content)
    elif args.format == "pdf":
        render_pdf(audit_report, out_path, logo_path=logo_path)

    counts = audit_report.severity_counts()
    confirmed = len([f for f in findings if f.confidence == "confirmed"])
    likely = len(findings) - confirmed
    print(f"[vritra-audit] Done in {(finished - started).total_seconds():.1f}s. "
          f"{len(findings)} finding(s) ({confirmed} confirmed, {likely} likely) — "
          f"CRITICAL:{counts.get(4,0)} HIGH:{counts.get(3,0)} "
          f"MEDIUM:{counts.get(2,0)} LOW:{counts.get(1,0)} INFO:{counts.get(0,0)}")
    print(f"[vritra-audit] Report ({args.format}) written to {out_path}")


if __name__ == "__main__":
    main()
