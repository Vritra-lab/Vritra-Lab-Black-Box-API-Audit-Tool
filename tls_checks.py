"""
TLS/certificate inspection — black-box, read-only. Opens a TLS connection
to the target, reads the negotiated protocol version and the peer
certificate, and checks expiry, self-signed status, and protocol strength.
Uses only Python's stdlib ssl/socket, no external tools.
"""
from __future__ import annotations
import ssl
import socket
import datetime
from urllib.parse import urlparse
from models import Finding, Severity

WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
EXPIRY_WARN_DAYS = 30


def _parse_cert_date(date_str: str) -> datetime.datetime:
    # cert dates look like 'Jun  1 00:00:00 2026 GMT'
    return datetime.datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=datetime.timezone.utc
    )


def check_tls(base_url: str, timeout: int = 8) -> list[Finding]:
    parsed = urlparse(base_url)
    if parsed.scheme != "https":
        return []  # separate finding already raised by check_https_enforced

    host = parsed.hostname
    port = parsed.port or 443
    findings: list[Finding] = []

    # --- protocol version + cert via a verifying context (normal client view) ---
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version()
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as e:
        # cert didn't verify — check WHY using a non-verifying context so we
        # can still report protocol/expiry, and flag the trust failure itself
        findings.append(Finding(
            check_id="TLS-002",
            title="TLS certificate failed verification",
            severity=Severity.CRITICAL,
            endpoint=base_url,
            description="The certificate presented by the server did not "
                         "pass standard trust verification (e.g. "
                         "self-signed, expired, wrong hostname, or "
                         "untrusted CA). Clients that correctly enforce "
                         "certificate validation will refuse to connect, "
                         "and clients that don't are vulnerable to "
                         "man-in-the-middle attacks.",
            evidence=str(e),
            recommendation="Issue a certificate from a trusted CA (e.g. "
                           "Let's Encrypt) covering the exact hostname in "
                           "use, and ensure the full chain is served.",
        ))
        try:
            noverify_ctx = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with noverify_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    proto = ssock.version()
                    cert = ssock.getpeercert()
        except Exception:
            return findings
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError) as e:
        findings.append(Finding(
            check_id="TLS-003",
            title="Could not establish TLS connection",
            severity=Severity.INFO,
            endpoint=base_url,
            description="A TLS connection to the target could not be "
                         "established for certificate inspection.",
            evidence=str(e),
            recommendation="Verify the host/port and that a TLS listener is "
                           "actually present.",
        ))
        return findings

    if proto in WEAK_PROTOCOLS:
        findings.append(Finding(
            check_id="TLS-004",
            title=f"Weak TLS protocol version negotiated: {proto}",
            severity=Severity.HIGH,
            endpoint=base_url,
            description=f"The server negotiated {proto}, which is "
                         f"deprecated and has known weaknesses. Modern "
                         f"clients and standards expect TLS 1.2 or higher.",
            evidence=f"Negotiated protocol: {proto}",
            recommendation="Disable TLS 1.0/1.1/SSLv3 on the server and "
                           "require TLS 1.2 or 1.3 only.",
        ))

    if cert:
        not_after = cert.get("notAfter")
        if not_after:
            try:
                expiry = _parse_cert_date(not_after)
                now = datetime.datetime.now(datetime.timezone.utc)
                days_left = (expiry - now).days
                if days_left < 0:
                    findings.append(Finding(
                        check_id="TLS-005",
                        title="TLS certificate has expired",
                        severity=Severity.CRITICAL,
                        endpoint=base_url,
                        description="The presented certificate's notAfter "
                                     "date is in the past.",
                        evidence=f"notAfter={not_after} ({abs(days_left)} days ago)",
                        recommendation="Renew the certificate immediately; "
                                       "most clients will hard-fail on an "
                                       "expired cert.",
                    ))
                elif days_left < EXPIRY_WARN_DAYS:
                    findings.append(Finding(
                        check_id="TLS-006",
                        title=f"TLS certificate expires soon ({days_left} days)",
                        severity=Severity.MEDIUM,
                        endpoint=base_url,
                        description="The certificate is approaching its "
                                     "expiry date.",
                        evidence=f"notAfter={not_after} ({days_left} days remaining)",
                        recommendation="Renew the certificate, and if this "
                                       "isn't automated (e.g. via ACME/"
                                       "Let's Encrypt renewal), automate it "
                                       "to avoid this recurring.",
                    ))
            except ValueError:
                pass

        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        if issuer and subject and issuer.get("organizationName") == subject.get("organizationName") \
                and issuer.get("commonName") == subject.get("commonName"):
            findings.append(Finding(
                check_id="TLS-007",
                title="Certificate appears self-signed",
                severity=Severity.HIGH,
                endpoint=base_url,
                description="The certificate's issuer and subject match, "
                             "indicating it is self-signed rather than "
                             "issued by a trusted CA.",
                evidence=f"issuer={issuer}, subject={subject}",
                recommendation="Replace with a certificate from a trusted "
                               "public CA for any client-facing endpoint.",
            ))

    return findings
