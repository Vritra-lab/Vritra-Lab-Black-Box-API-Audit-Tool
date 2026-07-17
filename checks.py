"""
Passive, non-destructive API security checks.

Design principle: every check here either (a) reads response metadata from a
request the tool is already making, or (b) sends ordinary, well-formed
requests (including ones intentionally missing auth) to see how the API
responds. Nothing here sends malformed/injection payloads, brute-forces
credentials, or attempts to exploit anything. This tool answers
"is this API configured safely by default" — not "can I break in."
"""
from __future__ import annotations
import re
import time
import requests
from urllib.parse import urljoin, urlparse
from models import Finding, Severity

TIMEOUT = 8
USER_AGENT = "VritraLab-AuditTool/0.1 (passive-scan; contact: audit@vritralab.example)"

COMMON_DOC_PATHS = [
    "/swagger.json", "/swagger-ui.html", "/swagger-ui/", "/api-docs",
    "/openapi.json", "/openapi.yaml", "/docs", "/redoc",
    "/.well-known/openapi.json", "/graphql", "/actuator", "/actuator/health",
    "/debug", "/status", "/metrics", "/.env", "/.git/config",
]

SENSITIVE_HEADER_LEAKS = ["server", "x-powered-by", "x-aspnet-version", "x-runtime"]

SECURITY_HEADERS = {
    "strict-transport-security": Severity.MEDIUM,
    "x-content-type-options": Severity.LOW,
    "x-frame-options": Severity.LOW,
    "content-security-policy": Severity.LOW,
}

STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"at [\w$.]+\(.*:\d+:\d+\)"),  # JS-ish
    re.compile(r"\.java:\d+\)"),
    re.compile(r"Exception in thread"),
    re.compile(r"Fatal error:.*on line \d+"),
]


def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    return s


def check_https_enforced(base_url: str) -> list[Finding]:
    findings = []
    parsed = urlparse(base_url)
    if parsed.scheme == "http":
        try:
            https_url = base_url.replace("http://", "https://", 1)
            r = requests.get(https_url, timeout=TIMEOUT, verify=True)
            findings.append(Finding(
                check_id="TLS-001",
                title="Base URL provided over plain HTTP, but HTTPS is available",
                severity=Severity.HIGH,
                endpoint=base_url,
                description="The audited base URL uses http:// rather than https://, "
                             "meaning requests and responses (including any auth tokens) "
                             "are sent unencrypted unless the client happens to upgrade.",
                evidence=f"GET {base_url} used scheme 'http'; {https_url} responded "
                         f"with status {r.status_code}.",
                recommendation="Serve the API exclusively over HTTPS and redirect all "
                               "HTTP traffic to HTTPS (301) at the edge/load balancer.",
            ))
        except requests.RequestException:
            findings.append(Finding(
                check_id="TLS-001b",
                title="Base URL provided over plain HTTP; HTTPS endpoint unreachable",
                severity=Severity.CRITICAL,
                endpoint=base_url,
                description="The audited base URL uses http:// and no working HTTPS "
                             "equivalent could be reached.",
                evidence=f"GET {base_url} used scheme 'http'; HTTPS variant failed to connect.",
                recommendation="Provision TLS and enforce HTTPS for all API traffic.",
            ))
    return findings


def check_security_headers(base_url: str, sess: requests.Session) -> list[Finding]:
    findings = []
    try:
        r = sess.get(base_url, timeout=TIMEOUT)
    except requests.RequestException as e:
        return [Finding(
            check_id="CONN-000",
            title="Could not connect to base URL",
            severity=Severity.INFO,
            endpoint=base_url,
            description="The base URL could not be reached, so header-based checks "
                         "were skipped for this path.",
            evidence=str(e),
            recommendation="Verify the target URL is correct and reachable from the "
                           "network this tool runs on.",
        )]

    headers_lower = {k.lower(): v for k, v in r.headers.items()}

    for header, severity in SECURITY_HEADERS.items():
        if header not in headers_lower:
            findings.append(Finding(
                check_id=f"HDR-{header.upper()}",
                title=f"Missing security header: {header}",
                severity=severity,
                endpoint=base_url,
                description=f"The response did not include a '{header}' header.",
                evidence=f"Response headers observed: {sorted(headers_lower.keys())}",
                recommendation=f"Add the '{header}' header with an appropriate policy "
                               f"value at the application or edge/CDN layer.",
            ))

    for leak in SENSITIVE_HEADER_LEAKS:
        if leak in headers_lower:
            findings.append(Finding(
                check_id=f"LEAK-{leak.upper()}",
                title=f"Server/version information disclosed via '{leak}' header",
                severity=Severity.LOW,
                endpoint=base_url,
                description="The server discloses implementation details in response "
                             "headers, which can help an attacker fingerprint known "
                             "vulnerabilities for the specific version in use.",
                evidence=f"{leak}: {headers_lower[leak]}",
                recommendation=f"Suppress or genericize the '{leak}' header at the "
                               f"web server / reverse proxy layer.",
            ))

    cors = headers_lower.get("access-control-allow-origin")
    if cors == "*" and headers_lower.get("access-control-allow-credentials") == "true":
        findings.append(Finding(
            check_id="CORS-001",
            title="Wildcard CORS origin combined with credentials allowed",
            severity=Severity.CRITICAL,
            endpoint=base_url,
            description="The API allows any origin ('*') while also allowing "
                         "credentials, which most browsers will refuse but which "
                         "indicates a misconfigured CORS policy that may work "
                         "unintentionally in some clients or be exploitable via "
                         "reflected-origin bugs elsewhere in the stack.",
            evidence=f"Access-Control-Allow-Origin: *, Access-Control-Allow-Credentials: true",
            recommendation="Set Access-Control-Allow-Origin to an explicit allow-list "
                           "of trusted origins when credentials are permitted.",
        ))
    elif cors == "*":
        findings.append(Finding(
            check_id="CORS-002",
            title="Wildcard CORS origin",
            severity=Severity.INFO,
            endpoint=base_url,
            description="The API allows cross-origin requests from any origin. This "
                         "is often intentional for public, unauthenticated APIs but "
                         "should be verified.",
            evidence="Access-Control-Allow-Origin: *",
            recommendation="Confirm this is intentional for a public API; scope to "
                           "specific origins if any endpoint returns sensitive data.",
        ))

    return findings


def check_exposed_debug_paths(base_url: str, sess: requests.Session) -> list[Finding]:
    findings = []

    # Baseline: request a random, definitely-nonexistent path first. Some
    # servers (SPAs, catch-all routers) return 200 for everything, which
    # would otherwise make every path below look "exposed." Only flag a
    # path if its response actually differs from this baseline.
    import uuid
    probe_path = f"/__vritra_probe_{uuid.uuid4().hex[:12]}"
    baseline_status, baseline_len = None, None
    try:
        base_r = sess.get(urljoin(base_url.rstrip("/") + "/", probe_path.lstrip("/")),
                           timeout=TIMEOUT, allow_redirects=False)
        baseline_status, baseline_len = base_r.status_code, len(base_r.content)
    except requests.RequestException:
        pass

    for path in COMMON_DOC_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = sess.get(url, timeout=TIMEOUT, allow_redirects=False)
        except requests.RequestException:
            continue
        if r.status_code not in (200, 201) or len(r.content) == 0:
            continue

        looks_like_catchall = (
            baseline_status in (200, 201)
            and r.status_code == baseline_status
            and abs(len(r.content) - baseline_len) < 20
        )
        if looks_like_catchall:
            continue  # same response as a guaranteed-nonexistent path — not a real finding

        severity = Severity.HIGH if path in (
            "/.env", "/.git/config", "/actuator", "/debug"
        ) else Severity.MEDIUM
        findings.append(Finding(
            check_id="EXPOSE-" + path.strip("/").replace("/", "-").upper(),
            title=f"Potentially sensitive path publicly accessible: {path}",
            severity=severity,
            endpoint=url,
            description=f"'{path}' returned HTTP {r.status_code}, suggesting it "
                         f"is reachable without authentication. Depending on "
                         f"contents this may expose internal configuration, API "
                         f"schemas, or operational metadata to anyone.",
            evidence=f"GET {url} -> {r.status_code}, content-length={len(r.content)} "
                     f"(baseline for a known-nonexistent path: {baseline_status}, {baseline_len} bytes)",
            recommendation="Restrict access to internal/debug/documentation "
                           "endpoints to authenticated operators or internal "
                           "networks only, or remove them from production.",
            confidence="confirmed" if r.status_code == 200 else "likely",
        ))
    return findings


def check_unauthenticated_access(endpoints: list[str], sess: requests.Session) -> list[Finding]:
    """For endpoints the user has flagged as expected to require auth, verify
    that requesting them WITHOUT any auth header is actually rejected."""
    findings = []
    for ep in endpoints:
        try:
            r = sess.get(ep, timeout=TIMEOUT)
        except requests.RequestException as e:
            findings.append(Finding(
                check_id="AUTH-CONN",
                title=f"Could not reach flagged endpoint {ep}",
                severity=Severity.INFO,
                endpoint=ep,
                description="Endpoint was unreachable during the unauthenticated-access check.",
                evidence=str(e),
                recommendation="Verify the endpoint URL and network reachability.",
            ))
            continue
        if r.status_code not in (401, 403):
            findings.append(Finding(
                check_id="AUTH-001",
                title="Endpoint expected to require auth did not return 401/403",
                severity=Severity.CRITICAL,
                endpoint=ep,
                description="This endpoint was listed as requiring authentication, "
                             "but responded without rejecting an unauthenticated "
                             "request, which may indicate missing or misconfigured "
                             "access control.",
                evidence=f"GET {ep} with no Authorization header -> HTTP {r.status_code}",
                recommendation="Verify authentication middleware is applied to this "
                               "route and confirm it correctly rejects requests "
                               "lacking valid credentials.",
            ))
    return findings


def check_verbose_errors(base_url: str, sess: requests.Session) -> list[Finding]:
    findings = []
    probe_url = urljoin(base_url.rstrip("/") + "/", "this-path-should-not-exist-vritra-probe")
    try:
        r = sess.get(probe_url, timeout=TIMEOUT)
    except requests.RequestException:
        return findings
    body = r.text[:5000] if r.text else ""
    for pattern in STACK_TRACE_PATTERNS:
        if pattern.search(body):
            findings.append(Finding(
                check_id="ERR-001",
                title="Stack trace or verbose error detail exposed to clients",
                severity=Severity.MEDIUM,
                endpoint=probe_url,
                description="Requesting a nonexistent route returned what appears "
                             "to be an internal stack trace or verbose error, which "
                             "can leak framework versions, file paths, or internal "
                             "logic useful to an attacker.",
                evidence=body[:300] + ("..." if len(body) > 300 else ""),
                recommendation="Return generic error responses to clients in "
                               "production; log detailed errors server-side only.",
            ))
            break
    return findings


def check_rate_limiting(base_url: str, sess: requests.Session, burst: int = 20) -> list[Finding]:
    statuses = []
    start = time.time()
    for _ in range(burst):
        try:
            r = sess.get(base_url, timeout=TIMEOUT)
            statuses.append(r.status_code)
        except requests.RequestException:
            statuses.append(None)
    elapsed = time.time() - start

    saw_429 = any(s == 429 for s in statuses)
    has_ratelimit_headers = False
    try:
        r = sess.get(base_url, timeout=TIMEOUT)
        keys = {k.lower() for k in r.headers.keys()}
        has_ratelimit_headers = any("ratelimit" in k for k in keys)
    except requests.RequestException:
        pass

    if not saw_429 and not has_ratelimit_headers:
        return [Finding(
            check_id="RATE-001",
            title="No rate limiting observed on repeated requests",
            severity=Severity.MEDIUM,
            endpoint=base_url,
            description=f"Sent {burst} requests to the base URL in {elapsed:.1f}s "
                         f"with no HTTP 429 responses and no rate-limit headers "
                         f"observed. This may indicate the endpoint has no rate "
                         f"limiting, which can enable abuse, scraping, or "
                         f"credential-stuffing at scale.",
            evidence=f"Status codes observed: {statuses}",
            recommendation="Add rate limiting (per-IP and/or per-credential) at the "
                           "application or gateway layer, and expose standard "
                           "RateLimit-* headers.",
            confidence="likely",
        )]
    return []


def check_http_methods(base_url: str, sess: requests.Session) -> list[Finding]:
    findings = []
    try:
        r = sess.options(base_url, timeout=TIMEOUT)
    except requests.RequestException:
        return findings
    allow = r.headers.get("Allow", "")
    risky = {"TRACE", "TRACK", "CONNECT"}
    found_risky = [m for m in risky if m in allow.upper()]
    if found_risky:
        findings.append(Finding(
            check_id="METHOD-001",
            title=f"Potentially unnecessary HTTP methods enabled: {', '.join(found_risky)}",
            severity=Severity.LOW,
            endpoint=base_url,
            description="The server advertises support for HTTP methods that are "
                         "rarely needed by APIs and have historically been "
                         "associated with cross-site tracing and similar issues.",
            evidence=f"Allow: {allow}",
            recommendation="Disable TRACE/TRACK/CONNECT at the web server unless "
                           "explicitly required.",
        ))
    return findings


def check_cookie_flags(base_url: str, sess: requests.Session) -> list[Finding]:
    """Inspects Set-Cookie headers for Secure/HttpOnly/SameSite. Uses the raw
    header rather than the parsed cookiejar since Python's http.cookies
    normalizes away some of what we need to check."""
    findings = []
    try:
        r = sess.get(base_url, timeout=TIMEOUT)
    except requests.RequestException:
        return findings

    raw_cookies = r.raw.headers.get_all("Set-Cookie") if hasattr(r.raw, "headers") else None
    if not raw_cookies:
        sc = r.headers.get("Set-Cookie")
        raw_cookies = [sc] if sc else []

    for cookie_str in raw_cookies:
        name = cookie_str.split("=", 1)[0].strip()
        lower = cookie_str.lower()
        missing = []
        if "secure" not in lower and base_url.startswith("https"):
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            severity = Severity.HIGH if "Secure" in missing else Severity.MEDIUM
            findings.append(Finding(
                check_id="COOKIE-001",
                title=f"Cookie '{name}' missing security flag(s): {', '.join(missing)}",
                severity=severity,
                endpoint=base_url,
                description=f"The cookie '{name}' was set without the "
                             f"following flag(s): {', '.join(missing)}. "
                             f"Missing Secure allows the cookie to be sent "
                             f"over plain HTTP; missing HttpOnly allows "
                             f"client-side JS (and thus XSS) to read it; "
                             f"missing SameSite widens CSRF exposure.",
                evidence=cookie_str,
                recommendation=f"Set {', '.join(missing)} on this cookie "
                               f"unless there's a specific reason it needs "
                               f"to be readable by JS or sent cross-site.",
            ))
    return findings


REDIRECT_PARAM_NAMES = ["redirect", "redirect_uri", "next", "url", "return", "returnUrl", "continue"]
CANARY_HOST = "vritra-audit-canary.example"


def check_open_redirect(base_url: str, sess: requests.Session) -> list[Finding]:
    """Passive-ish: appends a benign external hostname to common redirect
    parameters and checks whether the server reflects it unsanitized into a
    Location header. No exploitation — the 'payload' is just a hostname
    that doesn't belong to the target, used purely as a canary."""
    findings = []
    for param in REDIRECT_PARAM_NAMES:
        test_url = f"{base_url.rstrip('/')}/?{param}=https://{CANARY_HOST}/"
        try:
            r = sess.get(test_url, timeout=TIMEOUT, allow_redirects=False)
        except requests.RequestException:
            continue
        location = r.headers.get("Location", "")
        if r.status_code in (301, 302, 303, 307, 308) and CANARY_HOST in location:
            findings.append(Finding(
                check_id="REDIR-001",
                title=f"Open redirect via '{param}' parameter",
                severity=Severity.MEDIUM,
                endpoint=test_url,
                description=f"Setting the '{param}' query parameter to an "
                             f"arbitrary external URL caused the server to "
                             f"redirect there directly. This can be used in "
                             f"phishing (a link to the trusted domain that "
                             f"silently forwards to an attacker-controlled "
                             f"site) and sometimes to leak auth tokens "
                             f"passed in the URL fragment/query on redirect.",
                evidence=f"GET {test_url} -> {r.status_code}, Location: {location}",
                recommendation=f"Validate '{param}' against an allow-list of "
                               f"known-good paths/domains before redirecting, "
                               f"or only allow relative paths.",
                confidence="confirmed",
            ))
    return findings


REFLECT_MARKER = "vritraCanary9f3a"


def check_reflected_input(base_url: str, sess: requests.Session) -> list[Finding]:
    """Sends a benign, inert marker string as a query parameter and checks
    whether it's reflected back verbatim, unescaped, in an HTML response.
    This alone isn't XSS — it's a signal that user input reaches the
    response without encoding, which is the precondition for it. No script
    payload is ever sent."""
    findings = []
    test_url = f"{base_url.rstrip('/')}/?q={REFLECT_MARKER}"
    try:
        r = sess.get(test_url, timeout=TIMEOUT)
    except requests.RequestException:
        return findings
    content_type = r.headers.get("Content-Type", "")
    if "html" in content_type.lower() and REFLECT_MARKER in r.text:
        findings.append(Finding(
            check_id="REFLECT-001",
            title="Unescaped input reflection in HTML response",
            severity=Severity.MEDIUM,
            endpoint=test_url,
            description="A benign marker string passed as a query parameter "
                         "was reflected verbatim in an HTML response. This "
                         "doesn't confirm exploitability on its own, but "
                         "shows user input reaches the response without "
                         "apparent output encoding — the precondition for "
                         "reflected XSS if this parameter is ever rendered "
                         "in a script/attribute/HTML context.",
            evidence=f"GET {test_url} -> marker '{REFLECT_MARKER}' found "
                     f"unescaped in response body (Content-Type: {content_type})",
            recommendation="Ensure all user-controlled input is "
                           "HTML/attribute/JS-encoded appropriately for the "
                           "context it's rendered in before output. Manual "
                           "verification recommended — this check does not "
                           "confirm an actual script execution context.",
            confidence="likely",
        ))
    return findings


def check_graphql_introspection(base_url: str, sess: requests.Session) -> list[Finding]:
    """If a /graphql endpoint exists, sends the standard read-only
    introspection query (__schema) — this is a normal GraphQL query, not an
    exploit — and flags it if introspection is enabled, since that exposes
    the full internal schema (types, mutations, field names) to anyone."""
    findings = []
    url = urljoin(base_url.rstrip("/") + "/", "graphql")
    query = {"query": "{__schema{queryType{name}}}"}
    try:
        r = sess.post(url, json=query, timeout=TIMEOUT)
    except requests.RequestException:
        return findings
    if r.status_code == 200:
        try:
            data = r.json()
        except ValueError:
            return findings
        if data.get("data", {}).get("__schema"):
            findings.append(Finding(
                check_id="GRAPHQL-001",
                title="GraphQL introspection enabled",
                severity=Severity.MEDIUM,
                endpoint=url,
                description="The GraphQL endpoint responded to a standard "
                             "introspection query, exposing the complete "
                             "schema — every type, field, query, and "
                             "mutation the API supports. This is often left "
                             "on from development and gives an attacker a "
                             "full map of the API's internals, including "
                             "unused/undocumented mutations.",
                evidence=f"POST {url} with introspection query -> schema data returned",
                recommendation="Disable introspection in production (most "
                               "GraphQL server libraries have a "
                               "one-line config flag for this), or restrict "
                               "it to authenticated internal users.",
                confidence="confirmed",
            ))
    return findings


ALL_CHECKS = [
    "https_enforced",
    "security_headers",
    "exposed_debug_paths",
    "unauthenticated_access",
    "verbose_errors",
    "rate_limiting",
    "http_methods",
    "cookie_flags",
    "open_redirect",
    "reflected_input",
    "graphql_introspection",
]


def run_all_checks(base_url: str, protected_endpoints: list[str] | None = None,
                    burst: int = 20) -> list[Finding]:
    sess = _session()
    findings: list[Finding] = []

    findings += check_https_enforced(base_url)
    findings += check_security_headers(base_url, sess)
    findings += check_exposed_debug_paths(base_url, sess)
    if protected_endpoints:
        findings += check_unauthenticated_access(protected_endpoints, sess)
    findings += check_verbose_errors(base_url, sess)
    findings += check_rate_limiting(base_url, sess, burst=burst)
    findings += check_http_methods(base_url, sess)
    findings += check_cookie_flags(base_url, sess)
    findings += check_open_redirect(base_url, sess)
    findings += check_reflected_input(base_url, sess)
    findings += check_graphql_introspection(base_url, sess)

    return findings
