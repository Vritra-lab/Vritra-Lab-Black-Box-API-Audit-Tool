"""
OpenAPI/Swagger spec ingestion for endpoint auto-discovery.

Given a spec (local file or URL, JSON or YAML), extracts every operation
(method + path), whether it declares a security requirement, and builds
full URLs against a base. This replaces hand-listing --protected endpoints
with something derived from the API's own contract, which is both more
accurate (won't miss endpoints) and more complete (catches ones you forgot
about).
"""
from __future__ import annotations
import json
from urllib.parse import urljoin
import requests

try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False


class SpecEndpoint:
    def __init__(self, method: str, path: str, requires_auth: bool, operation_id: str = ""):
        self.method = method.upper()
        self.path = path
        self.requires_auth = requires_auth
        self.operation_id = operation_id

    def full_url(self, base_url: str) -> str:
        return urljoin(base_url.rstrip("/") + "/", self.path.lstrip("/"))

    def __repr__(self):
        auth = "auth" if self.requires_auth else "open"
        return f"{self.method} {self.path} [{auth}]"


def _load_raw_spec(source: str) -> dict:
    if source.startswith("http://") or source.startswith("https://"):
        r = requests.get(source, timeout=10)
        text = r.text
    else:
        with open(source) as f:
            text = f.read()

    text_stripped = text.strip()
    if text_stripped.startswith("{"):
        return json.loads(text)
    if _HAS_YAML:
        return yaml.safe_load(text)
    # last resort: try JSON anyway
    return json.loads(text)


def discover_endpoints(spec_source: str) -> list[SpecEndpoint]:
    """Parses an OpenAPI 3.x or Swagger 2.0 spec into a flat endpoint list."""
    spec = _load_raw_spec(spec_source)
    endpoints: list[SpecEndpoint] = []

    global_security = spec.get("security")  # OpenAPI 3 / Swagger 2 both use this key
    security_schemes_defined = bool(
        spec.get("components", {}).get("securitySchemes")
        or spec.get("securityDefinitions")  # Swagger 2
    )

    paths = spec.get("paths", {})
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            if not isinstance(operation, dict):
                continue

            op_security = operation.get("security", None)
            if op_security is not None:
                requires_auth = len(op_security) > 0
            elif global_security is not None:
                requires_auth = len(global_security) > 0
            else:
                requires_auth = False  # no security declared anywhere = assume open

            # only meaningful if the spec actually defines schemes at all
            if not security_schemes_defined:
                requires_auth = False

            endpoints.append(SpecEndpoint(
                method=method,
                path=path,
                requires_auth=requires_auth,
                operation_id=operation.get("operationId", ""),
            ))

    return endpoints


def summarize(endpoints: list[SpecEndpoint]) -> str:
    auth_count = sum(1 for e in endpoints if e.requires_auth)
    return (f"{len(endpoints)} endpoint(s) discovered — "
            f"{auth_count} declare a security requirement, "
            f"{len(endpoints) - auth_count} appear open")
