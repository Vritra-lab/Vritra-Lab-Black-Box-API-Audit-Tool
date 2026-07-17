"""
JWT structural analysis — black-box, no signature verification needed.

If the person auditing supplies a bearer token (their own test token, not
one they stole from someone else), we decode its header and payload
(base64, no crypto) and check for structural red flags. We never attempt
to forge, crack, or verify a signature — that would cross from "audit" into
"attack." This only reads what the token itself already discloses in
plaintext, which is everything except the signature.
"""
from __future__ import annotations
import base64
import json
import time
from models import Finding, Severity

RISKY_ALGS = {"none", "None", "NONE"}
WEAK_ALGS = {"HS256"}  # not weak per se, but symmetric — flagged only as informational context


def _b64_decode(segment: str) -> dict | None:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return None


def check_jwt_structure(token: str, endpoint: str = "(provided token)") -> list[Finding]:
    findings: list[Finding] = []
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:]

    parts = token.split(".")
    if len(parts) != 3:
        return []  # not a JWT (opaque token) — nothing to analyze structurally

    header = _b64_decode(parts[0])
    payload = _b64_decode(parts[1])
    if header is None or payload is None:
        return []

    alg = header.get("alg", "")
    if alg in RISKY_ALGS:
        findings.append(Finding(
            check_id="JWT-ALG-NONE",
            title="JWT uses 'none' algorithm",
            severity=Severity.CRITICAL,
            endpoint=endpoint,
            description="This token's header declares alg='none', meaning "
                         "no signature is required at all. If the "
                         "server-side verifier accepts this (some JWT "
                         "libraries historically did unless explicitly "
                         "configured not to), anyone can forge an arbitrary "
                         "token by simply setting any payload and no "
                         "signature.",
            evidence=f"header={header}",
            recommendation="Explicitly allow-list accepted algorithms "
                           "server-side (never derive the algorithm from "
                           "the token itself) and reject 'none' outright.",
            confidence="confirmed",
        ))

    exp = payload.get("exp")
    if exp is None:
        findings.append(Finding(
            check_id="JWT-NO-EXP",
            title="JWT has no expiry claim",
            severity=Severity.MEDIUM,
            endpoint=endpoint,
            description="This token has no 'exp' claim, meaning it's valid "
                         "forever unless the server tracks revocation "
                         "separately. A leaked token with no expiry is a "
                         "permanent credential.",
            evidence=f"payload claims present: {sorted(payload.keys())}",
            recommendation="Issue tokens with a bounded 'exp', and use "
                           "short-lived access tokens plus a separate "
                           "refresh token for long sessions.",
            confidence="confirmed",
        ))
    else:
        try:
            remaining = int(exp) - int(time.time())
            if remaining < 0:
                findings.append(Finding(
                    check_id="JWT-EXPIRED",
                    title="Supplied JWT is already expired",
                    severity=Severity.INFO,
                    endpoint=endpoint,
                    description="The token's 'exp' claim is in the past. "
                                 "Informational — likely just means a stale "
                                 "test token was supplied to this audit, "
                                 "not a server-side bug.",
                    evidence=f"exp={exp}, expired {abs(remaining)}s ago",
                    recommendation="Supply a fresh token if you intended to "
                                   "test authenticated endpoints.",
                    confidence="confirmed",
                ))
            elif remaining > 60 * 60 * 24 * 30:
                findings.append(Finding(
                    check_id="JWT-LONG-LIVED",
                    title=f"JWT has an unusually long lifetime ({remaining // 86400} days)",
                    severity=Severity.LOW,
                    endpoint=endpoint,
                    description="This token is valid for an unusually long "
                                 "time. Long-lived access tokens increase "
                                 "the blast radius of a leak (a stolen "
                                 "token stays useful for a long time).",
                    evidence=f"exp={exp} ({remaining // 86400} days from now)",
                    recommendation="Prefer short-lived access tokens (minutes "
                                   "to hours) with refresh-token rotation for "
                                   "longer sessions.",
                    confidence="confirmed",
                ))
        except (ValueError, TypeError):
            pass

    sensitive_claim_keys = {"password", "ssn", "secret", "credit_card", "api_key", "private_key"}
    found_sensitive = sensitive_claim_keys & {k.lower() for k in payload.keys()}
    if found_sensitive:
        findings.append(Finding(
            check_id="JWT-SENSITIVE-CLAIM",
            title=f"JWT payload contains sensitive-looking claim(s): {', '.join(sorted(found_sensitive))}",
            severity=Severity.HIGH,
            endpoint=endpoint,
            description="JWT payloads are base64-encoded, not encrypted — "
                         "anyone holding the token (including client-side "
                         "JS, browser storage, proxies, and logs) can read "
                         "them in plaintext. Claim names suggesting "
                         "sensitive data were found in the payload.",
            evidence=f"suspicious claim keys: {sorted(found_sensitive)}",
            recommendation="Never place secrets or sensitive PII directly "
                           "in a JWT payload; store a reference/ID and look "
                           "up the sensitive data server-side instead.",
            confidence="likely",
        ))

    return findings
