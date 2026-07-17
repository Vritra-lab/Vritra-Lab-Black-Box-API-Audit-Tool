"""
Cloud storage bucket discovery via naming-convention guessing.

Checks whether S3/GCS buckets matching common naming patterns for a
company exist and are publicly listable. This only sends requests to
Amazon's/Google's own public storage endpoints — never to the target's
infrastructure — and only ever reads (existence + listing check), never
downloads or modifies bucket contents. Misconfigured public buckets are
one of the most common, most damaging, and most avoidable exposures that
exist; this is standard practice in every OSINT/recon toolkit.
"""
from __future__ import annotations
import requests
from models import Finding, Severity

TIMEOUT = 8

BUCKET_SUFFIXES = [
    "", "-backup", "-backups", "-prod", "-production", "-staging", "-dev",
    "-assets", "-static", "-media", "-uploads", "-data", "-files",
    "-public", "-private", "-internal", "-logs", "-db", "-database",
    "-images", "-cdn", "-storage", "-archive",
]


def _guess_names(slug: str) -> list[str]:
    slug = slug.lower().strip()
    return [f"{slug}{suf}" for suf in BUCKET_SUFFIXES]


def check_s3_buckets(company_slug: str) -> list[Finding]:
    findings: list[Finding] = []
    for name in _guess_names(company_slug):
        url = f"https://{name}.s3.amazonaws.com/"
        try:
            r = requests.get(url, timeout=TIMEOUT)
        except requests.RequestException:
            continue

        if r.status_code == 200 and (b"<ListBucketResult" in r.content or b"Contents" in r.content):
            findings.append(Finding(
                check_id="OSINT-S3-PUBLIC",
                title=f"Publicly listable S3 bucket found: {name}",
                severity=Severity.HIGH,
                endpoint=url,
                description="An S3 bucket matching a common naming "
                             "pattern for this company exists and returns "
                             "a public directory listing — meaning its "
                             "file names (and contents, if object ACLs "
                             "are also public) are visible to anyone who "
                             "finds the bucket name.",
                evidence=f"GET {url} -> 200, bucket listing returned",
                recommendation="Review this bucket's contents and access "
                               "policy immediately. If it should be "
                               "private, restrict the bucket policy/ACL "
                               "and enable S3 Block Public Access; if "
                               "intentionally public, confirm nothing "
                               "sensitive is stored there.",
                category="security",
                confidence="confirmed",
            ))
        elif r.status_code == 403:
            findings.append(Finding(
                check_id="OSINT-S3-EXISTS",
                title=f"S3 bucket name in use (not publicly listable): {name}",
                severity=Severity.INFO,
                endpoint=url,
                description="A bucket with this name exists (403 "
                             "Forbidden, not 404 Not Found) but isn't "
                             "publicly listable. Informational — confirms "
                             "the name is claimed, useful for the "
                             "client's own asset inventory.",
                evidence=f"GET {url} -> 403",
                recommendation="No action needed if this bucket is "
                               "intentionally private and correctly "
                               "configured.",
                category="security",
                confidence="confirmed",
            ))
    return findings


def check_gcs_buckets(company_slug: str) -> list[Finding]:
    findings: list[Finding] = []
    for name in _guess_names(company_slug):
        url = f"https://storage.googleapis.com/{name}/"
        try:
            r = requests.get(url, timeout=TIMEOUT)
        except requests.RequestException:
            continue

        if r.status_code == 200 and b"<ListBucketResult" in r.content:
            findings.append(Finding(
                check_id="OSINT-GCS-PUBLIC",
                title=f"Publicly listable GCS bucket found: {name}",
                severity=Severity.HIGH,
                endpoint=url,
                description="A Google Cloud Storage bucket matching a "
                             "common naming pattern for this company "
                             "exists and returns a public directory "
                             "listing.",
                evidence=f"GET {url} -> 200, bucket listing returned",
                recommendation="Review this bucket's IAM policy "
                               "immediately — remove allUsers/allAuthenticatedUsers "
                               "read access unless the bucket is "
                               "intentionally public.",
                category="security",
                confidence="confirmed",
            ))
    return findings


def check_cloud_storage(company_slug: str) -> list[Finding]:
    return check_s3_buckets(company_slug) + check_gcs_buckets(company_slug)
