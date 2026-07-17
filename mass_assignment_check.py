"""
Mass assignment check — THE ONLY CHECK IN THIS TOOL THAT WRITES DATA.

Every other check in Vritra Lab's audit tool is read-only. This one sends
a real POST/PUT/PATCH with extra privilege-escalation-shaped fields
(isAdmin, role, etc.) merged into a legitimate payload, because that's the
only way to actually observe whether the server accepts fields it
shouldn't. There is no black-box way to test this without writing.

Because of that, this check:
  - is never included in ALL_CHECKS / run_all_checks / "run all" — it must
    be invoked explicitly
  - requires a separate, explicit confirmation beyond the tool's normal
    authorization prompt (enforced in audit.py / vritra_framework.py, not
    here, but this module assumes that gate has already passed)
  - only touches endpoints the operator explicitly names — never
    auto-discovered from a spec
  - tags every value it writes with a recognizable marker so the client
    can find and delete test records afterward
"""
from __future__ import annotations
import json
import requests
from models import Finding, Severity

TIMEOUT = 10
MARKER = "VRITRA_AUDIT_TEST"

CANDIDATE_PRIVILEGE_FIELDS = {
    "isAdmin": True,
    "is_admin": True,
    "admin": True,
    "role": "admin",
    "roles": ["admin"],
    "is_staff": True,
    "is_superuser": True,
    "permissions": ["admin"],
    "verified": True,
    "is_verified": True,
    "account_balance": 999999,
    "credits": 999999,
    "price": 0,
}


def check_mass_assignment(url: str, method: str, base_payload: dict,
                           sess: requests.Session, token: str = "") -> list[Finding]:
    """Sends base_payload merged with ONE candidate privilege field at a
    time (not all at once, so we can attribute which field was accepted),
    tagged with MARKER in any string fields. Flags a finding if the
    response reflects the privilege field back with the value we sent, or
    the response status suggests it was accepted (2xx) where a legitimate
    API should have ignored/rejected an unrecognized or unauthorized
    field."""
    findings: list[Finding] = []
    headers = {}
    if token:
        headers["Authorization"] = token if token.lower().startswith("bearer") else f"Bearer {token}"

    method = method.upper()
    send = {"POST": sess.post, "PUT": sess.put, "PATCH": sess.patch}.get(method)
    if send is None:
        return [Finding(
            check_id="MASSASSIGN-BADMETHOD",
            title=f"Unsupported method for mass assignment test: {method}",
            severity=Severity.INFO,
            endpoint=url,
            description="Only POST, PUT, and PATCH are supported for this check.",
            evidence=f"method={method}",
            recommendation="Use POST/PUT/PATCH.",
            confidence="informational",
        )]

    for field, value in CANDIDATE_PRIVILEGE_FIELDS.items():
        payload = dict(base_payload)
        payload[field] = value
        # tag any string field so the client can find/delete this test record
        for k, v in list(payload.items()):
            if isinstance(v, str) and k not in CANDIDATE_PRIVILEGE_FIELDS:
                payload[k] = f"{v} [{MARKER}]"

        try:
            r = send(url, json=payload, timeout=TIMEOUT, headers=headers)
        except requests.RequestException:
            continue

        if r.status_code not in (200, 201, 202):
            continue

        try:
            resp_json = r.json()
        except ValueError:
            resp_json = None

        accepted = False
        evidence_detail = f"HTTP {r.status_code}"
        if isinstance(resp_json, dict) and field in resp_json:
            if resp_json[field] == value:
                accepted = True
                evidence_detail += f", response echoes {field}={resp_json[field]!r}"

        if accepted:
            findings.append(Finding(
                check_id="MASSASSIGN-001",
                title=f"Mass assignment: unauthorized field '{field}' accepted",
                severity=Severity.CRITICAL,
                endpoint=url,
                description=f"Sending '{field}': {value!r} in the request "
                             f"body (in addition to the legitimate payload "
                             f"fields) was accepted and echoed back by the "
                             f"server, meaning the endpoint doesn't "
                             f"restrict which fields a client can set. "
                             f"Depending on the field, this can mean "
                             f"self-granted admin privileges, fabricated "
                             f"account balances, or other integrity "
                             f"violations achievable via a single API call.",
                evidence=f"{method} {url} with body containing '{field}': "
                         f"{value!r} -> {evidence_detail}",
                recommendation="Use an explicit allow-list (DTO/serializer) "
                               "for which fields a given endpoint accepts "
                               "from the client, rather than binding the "
                               "request body directly to an internal model. "
                               "Never trust client-supplied privilege or "
                               "financial fields.",
                confidence="confirmed",
            ))

    return findings
