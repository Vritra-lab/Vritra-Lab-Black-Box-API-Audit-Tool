"""
Access control checks — auth bypass tricks and IDOR heuristics.

Both checks here are read-only (GET/HEAD only, no state-changing methods
sent with intent to succeed). They test whether access control that
appears to work under normal conditions can be routed around, which is a
different (and often more revealing) question than "does this endpoint
have auth at all" — covered separately in checks.py.
"""
from __future__ import annotations
import re
import requests
from urllib.parse import urlsplit, urlunsplit
from models import Finding, Severity

TIMEOUT = 8

BYPASS_HEADER_SETS = [
    {"X-Original-URL": None},          # value filled in per-endpoint
    {"X-Rewrite-URL": None},
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Forwarded-Host": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
]


def _path_variants(path: str) -> dict[str, str]:
    """Generates path mutations that sometimes desync a reverse proxy's
    routing decision from the application's own auth check."""
    variants = {}
    if not path.endswith("/"):
        variants["trailing slash"] = path + "/"
    else:
        variants["no trailing slash"] = path.rstrip("/")

    variants["double leading slash"] = "/" + path.lstrip("/")
    variants["dot segment"] = path.rstrip("/") + "/."
    variants["url-encoded slash"] = path.replace("/", "%2f", 1)

    segments = path.rstrip("/").split("/")
    if segments and segments[-1]:
        last = segments[-1]
        if last != last.upper():
            segments[-1] = last.upper()
            variants["uppercase segment"] = "/".join(segments)
        if last != last.capitalize():
            segments2 = path.rstrip("/").split("/")
            segments2[-1] = last.capitalize()
            variants["capitalized segment"] = "/".join(segments2)

    return variants


def check_auth_bypass(endpoint: str, sess: requests.Session) -> list[Finding]:
    """Assumes `endpoint` is already known to reject plain unauthenticated
    GET (verified separately by check_unauthenticated_access). Tries path
    mutations and spoofable headers, with NO Authorization header, to see
    if any of them slip past access control that the plain request
    correctly blocks."""
    findings: list[Finding] = []
    parsed = urlsplit(endpoint)

    try:
        baseline = sess.get(endpoint, timeout=TIMEOUT)
    except requests.RequestException:
        return findings
    if baseline.status_code not in (401, 403):
        return findings  # not actually protected; covered by a different check

    # --- path mutation bypass ---
    for label, mutated_path in _path_variants(parsed.path).items():
        mutated_url = urlunsplit((parsed.scheme, parsed.netloc, mutated_path, parsed.query, ""))
        try:
            r = sess.get(mutated_url, timeout=TIMEOUT)
        except requests.RequestException:
            continue
        if r.status_code == 200:
            findings.append(Finding(
                check_id="AUTHBYPASS-PATH",
                title=f"Auth bypass via path variation: {label}",
                severity=Severity.CRITICAL,
                endpoint=mutated_url,
                description=f"The endpoint correctly rejects a plain "
                             f"unauthenticated request ({baseline.status_code}), "
                             f"but a path variation ('{label}') reached the "
                             f"same resource and returned 200. This usually "
                             f"means a reverse proxy/router and the "
                             f"application disagree about the request path, "
                             f"and only one of them enforces auth.",
                evidence=f"Baseline: GET {endpoint} -> {baseline.status_code}. "
                         f"Variant: GET {mutated_url} -> {r.status_code}",
                recommendation="Normalize paths (case, trailing slash, dot "
                               "segments) at a single layer before both "
                               "routing and auth checks run, ideally at the "
                               "edge/reverse proxy, so app and proxy always "
                               "agree on the canonical path.",
                confidence="confirmed",
            ))

    # --- header-based bypass ---
    for header_set in BYPASS_HEADER_SETS:
        headers = {}
        for k, v in header_set.items():
            headers[k] = v if v is not None else endpoint
        try:
            r = sess.get(endpoint, timeout=TIMEOUT, headers=headers)
        except requests.RequestException:
            continue
        if r.status_code == 200:
            findings.append(Finding(
                check_id="AUTHBYPASS-HEADER",
                title=f"Auth bypass via spoofable header: {', '.join(headers.keys())}",
                severity=Severity.CRITICAL,
                endpoint=endpoint,
                description="The endpoint correctly rejects a plain "
                             "unauthenticated request, but adding a "
                             "client-controlled header (commonly trusted by "
                             "misconfigured proxies/load balancers as an "
                             "internal-routing or IP-allowlist signal) "
                             "caused it to return 200 without any "
                             "credentials.",
                evidence=f"GET {endpoint} with headers {headers} -> {r.status_code} "
                         f"(baseline without headers: {baseline.status_code})",
                recommendation="Never trust client-supplied headers for "
                               "authentication or IP-allowlisting decisions. "
                               "If a reverse proxy sets these headers "
                               "legitimately, strip any client-supplied "
                               "copies of them at the edge before they reach "
                               "the application.",
                confidence="confirmed",
            ))

    # --- method-based bypass (safe methods only: HEAD) ---
    try:
        r = sess.head(endpoint, timeout=TIMEOUT)
        if r.status_code == 200:
            findings.append(Finding(
                check_id="AUTHBYPASS-METHOD",
                title="Auth bypass via HTTP HEAD method",
                severity=Severity.MEDIUM,
                endpoint=endpoint,
                description="GET is correctly rejected without "
                             "credentials, but HEAD on the same endpoint "
                             "returns 200. Some frameworks apply "
                             "auth middleware only to specific methods. "
                             "HEAD responses don't include a body, so this "
                             "is primarily an information-disclosure signal "
                             "(existence/metadata) rather than full data "
                             "exposure, but indicates inconsistent "
                             "middleware coverage worth checking against "
                             "other methods too.",
                evidence=f"GET {endpoint} -> {baseline.status_code}; "
                         f"HEAD {endpoint} -> {r.status_code}",
                recommendation="Apply auth middleware to all methods on a "
                               "protected route, not just GET/POST — "
                               "explicitly enumerate allowed methods rather "
                               "than relying on framework defaults.",
                confidence="confirmed",
            ))
    except requests.RequestException:
        pass

    return findings


ID_PATTERN = re.compile(r"(\d+)(?!.*\d)")  # last integer run in the string


def check_idor(probe_url: str, token: str, sess: requests.Session,
                spread: int = 2) -> list[Finding]:
    """probe_url should be a real, working endpoint containing a numeric ID
    that the supplied token is legitimately authorized to access (e.g. the
    test account's own order/profile/resource). This walks nearby IDs with
    the SAME token to check whether the API differentiates by ownership or
    just by "is this ID's format valid." This only ever reads — no writes,
    no attempt to modify another user's data, just observes response
    shape."""
    findings: list[Finding] = []
    match = ID_PATTERN.search(probe_url)
    if not match:
        return findings  # no numeric ID found — can't probe

    original_id = int(match.group(1))
    start, end = match.span(1)
    headers = {"Authorization": token if token.lower().startswith("bearer") else f"Bearer {token}"}

    successes = []
    for offset in range(-spread, spread + 1):
        if offset == 0:
            continue
        candidate_id = original_id + offset
        if candidate_id < 0:
            continue
        candidate_url = probe_url[:start] + str(candidate_id) + probe_url[end:]
        try:
            r = sess.get(candidate_url, timeout=TIMEOUT, headers=headers)
        except requests.RequestException:
            continue
        if r.status_code == 200 and r.content and len(r.content) > 2:
            successes.append((candidate_id, candidate_url, len(r.content)))

    if successes:
        evidence_lines = "; ".join(f"id={cid} -> 200, {size} bytes" for cid, _, size in successes)
        findings.append(Finding(
            check_id="IDOR-001",
            title=f"Possible IDOR: {len(successes)} adjacent resource ID(s) accessible with the same token",
            severity=Severity.HIGH,
            endpoint=probe_url,
            description=f"Using the supplied token (authorized for ID "
                         f"{original_id}), {len(successes)} nearby ID(s) "
                         f"also returned 200 with a non-empty body. This "
                         f"does NOT confirm the returned data belongs to a "
                         f"different user/owner — that requires manually "
                         f"comparing response contents — but it shows the "
                         f"endpoint doesn't reject access to other IDs "
                         f"outright, which is the precondition for IDOR. "
                         f"Manually verify whether the returned objects "
                         f"actually belong to a different account.",
            evidence=evidence_lines,
            recommendation="Verify server-side that the authenticated "
                           "user/token actually owns the requested "
                           "resource ID before returning it — don't rely on "
                           "IDs being hard to guess as the only protection.",
            confidence="likely",
        ))
    return findings
