#!/usr/bin/env python3
"""
Vritra Framework — interactive console for Vritra Lab's audit modules.

Styled after recon-ng / msfconsole: modules, options, workspaces.
Each "module" is a passive, non-destructive check from checks.py.

    vritra > show modules
    vritra > use recon/security_headers
    vritra (security_headers) > set URL https://api.example.com
    vritra (security_headers) > run
    vritra (security_headers) > back
    vritra > run all
    vritra > report out.md
"""
import cmd
import json
import sys
from datetime import datetime, timezone

import checks
import perf_checks
import tls_checks
import jwt_checks
import access_control_checks
import mass_assignment_check
from models import AuditReport, Finding, Severity, Benchmark
from report import render_markdown

# ---------------------------------------------------------------- colors --
class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    GREY = "\033[90m"

SEV_COLOR = {
    Severity.CRITICAL: C.MAGENTA,
    Severity.HIGH: C.RED,
    Severity.MEDIUM: C.YELLOW,
    Severity.LOW: C.BLUE,
    Severity.INFO: C.GREY,
}

BANNER = rf"""{C.GREEN}
   _   _____ _____ _____ ____      _      ___ ____
  \  \/   /\  __ ///_   /  __\    / \    / __)  __\
   \    /  |  __)|  |    __ (  ) / _ \  ( (__)  ) )
    \__/   |_|    |_|  |_| \_\  /_/ \_\  \___)_/\_\

  {C.RESET}{C.BOLD}V R I T R A   F R A M E W O R K{C.RESET}{C.GREEN}   v0.1
  {C.RESET}{C.DIM}passive api security audit console — audit first, fix on your terms{C.RESET}
"""

# ------------------------------------------------------------- registry --
# module_name -> (category, function, description, needs_protected)
MODULES = {
    "recon/https_enforced": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_https_enforced(url),
        "desc": "Checks whether the API is served over HTTPS.",
    },
    "recon/security_headers": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_security_headers(url, sess),
        "desc": "Checks HSTS/CSP/X-Frame-Options/CORS and header-based version leaks.",
    },
    "recon/exposed_debug_paths": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_exposed_debug_paths(url, sess),
        "desc": "Probes common debug/docs/config paths for public exposure.",
    },
    "access/unauthenticated_access": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_unauthenticated_access(protected, sess),
        "desc": "Confirms PROTECTED endpoints actually reject unauthenticated requests.",
    },
    "recon/verbose_errors": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_verbose_errors(url, sess),
        "desc": "Checks whether a bad route leaks a stack trace or internal error detail.",
    },
    "dos/rate_limiting": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_rate_limiting(url, sess, burst=burst),
        "desc": "Sends a burst of requests to check for throttling / rate-limit headers.",
    },
    "recon/http_methods": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_http_methods(url, sess),
        "desc": "Checks for legacy risky HTTP methods (TRACE/TRACK/CONNECT).",
    },
    "recon/cookie_flags": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_cookie_flags(url, sess),
        "desc": "Checks Set-Cookie headers for Secure/HttpOnly/SameSite flags.",
    },
    "recon/tls": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: tls_checks.check_tls(url),
        "desc": "Real TLS handshake — protocol version, self-signed status, cert expiry.",
    },
    "recon/open_redirect": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_open_redirect(url, sess),
        "desc": "Checks common redirect parameters for unsanitized external redirects.",
    },
    "recon/reflected_input": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_reflected_input(url, sess),
        "desc": "Checks whether a benign marker reflects unescaped in HTML responses.",
    },
    "recon/graphql_introspection": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: checks.check_graphql_introspection(url, sess),
        "desc": "Checks whether GraphQL introspection is enabled (schema exposure).",
    },
    "recon/jwt_structure": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: jwt_checks.check_jwt_structure(token, endpoint=url) if token else [],
        "desc": "Decodes the token set via 'set TOKEN <jwt>' — alg, expiry, sensitive claims. No signature check.",
    },
    "access/auth_bypass": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: [
            f for ep in protected for f in access_control_checks.check_auth_bypass(ep, sess)
        ],
        "desc": "Tries path/header/method tricks against PROTECTED endpoints that correctly reject plain unauthenticated requests.",
    },
    "access/idor": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: (
            access_control_checks.check_idor(idor_probe, token, sess) if idor_probe else []
        ),
        "desc": "Set via 'set IDOR_PROBE <url_with_a_real_id>' — walks nearby IDs with the same TOKEN. Read-only.",
    },
    "perf/latency": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: perf_checks.check_latency(url, sess),
        "desc": "Sequential baseline latency (p50/p95/max) — works against any language/stack.",
    },
    "perf/concurrency": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: perf_checks.check_concurrency(url, sess, concurrency=burst),
        "desc": "Bounded concurrent burst — checks error rate & latency degradation under load.",
    },
    "perf/compression": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: perf_checks.check_compression(url, sess),
        "desc": "Checks whether responses are compressed when the client supports it.",
    },
    "perf/caching_headers": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: perf_checks.check_caching_headers(url, sess),
        "desc": "Checks for Cache-Control/ETag/Last-Modified on GET endpoints.",
    },
    "perf/payload_size": {
        "fn": lambda url, sess, protected, burst, token, idor_probe: perf_checks.check_payload_size(url, sess),
        "desc": "Flags unusually large response bodies (possible over-fetching).",
    },
}

# modules whose fn returns (findings, benchmark) instead of just findings
BENCHMARK_MODULES = {"perf/latency", "perf/concurrency"}


class VritraConsole(cmd.Cmd):
    intro = BANNER
    prompt = f"{C.GREEN}vritra{C.RESET} > "

    def __init__(self):
        super().__init__()
        self.options = {"URL": "", "PROTECTED": "", "BURST": "20", "TOKEN": "", "LOGO": "", "IDOR_PROBE": ""}
        self.current_module = None
        self.findings: list[Finding] = []
        self.benchmarks: list[Benchmark] = []
        self.checks_run: list[str] = []
        self.started_at = None
        self.sess = checks._session()

    # ---- prompt / module context -----------------------------------
    def _refresh_prompt(self):
        if self.current_module:
            self.prompt = f"{C.GREEN}vritra{C.RESET} ({C.CYAN}{self.current_module.split('/')[-1]}{C.RESET}) > "
        else:
            self.prompt = f"{C.GREEN}vritra{C.RESET} > "

    def emptyline(self):
        pass

    # ---- show ---------------------------------------------------------
    def do_show(self, arg):
        """show modules | show options | show findings"""
        arg = arg.strip().lower()
        if arg == "modules":
            self._show_modules()
        elif arg == "options":
            self._show_options()
        elif arg == "findings":
            self._show_findings()
        else:
            print(f"{C.YELLOW}usage: show modules | show options | show findings{C.RESET}")

    def _show_modules(self):
        print(f"\n{C.BOLD}Modules{C.RESET}")
        print(f"{C.GREY}{'name':<34}{'description'}{C.RESET}")
        print(C.GREY + "-" * 90 + C.RESET)
        for name, m in MODULES.items():
            marker = f"{C.CYAN}*{C.RESET}" if name == self.current_module else " "
            print(f"{marker} {name:<32} {m['desc']}")
        print()

    def _show_options(self):
        print(f"\n{C.BOLD}Global options{C.RESET}")
        print(f"{'name':<12}{'value':<40}")
        print(C.GREY + "-" * 60 + C.RESET)
        for k, v in self.options.items():
            display = v if v else f"{C.GREY}unset{C.RESET}"
            print(f"{k:<12}{display}")
        print(f"\n{C.DIM}PROTECTED is a comma-separated list, used by access/unauthenticated_access{C.RESET}")
        print(f"{C.DIM}TOKEN is a bearer/JWT used by recon/jwt_structure — decoded locally, never sent anywhere{C.RESET}\n")

    def _show_findings(self):
        if not self.findings:
            print(f"{C.GREY}no findings yet — run some modules first{C.RESET}")
            return
        print(f"\n{C.BOLD}Findings ({len(self.findings)}){C.RESET}")
        for f in sorted(self.findings, key=lambda x: -x.severity):
            color = SEV_COLOR[f.severity]
            conf_tag = f"{C.GREY}[{f.confidence}]{C.RESET}" if f.confidence != "confirmed" else ""
            print(f"  {color}[{f.severity.label():<8}]{C.RESET} {f.title} {conf_tag} {C.GREY}({f.endpoint}){C.RESET}")
        print()

    # ---- use / back -----------------------------------------------
    def do_use(self, arg):
        """use <module_name>"""
        name = arg.strip()
        if name not in MODULES:
            print(f"{C.RED}no such module: {name}{C.RESET}  (try 'show modules')")
            return
        self.current_module = name
        self._refresh_prompt()
        print(f"{C.DIM}{MODULES[name]['desc']}{C.RESET}")

    def do_spec(self, arg):
        """spec <path_or_url> — discover endpoints from an OpenAPI/Swagger
        spec and merge auth-required ones into PROTECTED"""
        source = arg.strip()
        if not source:
            print(f"{C.YELLOW}usage: spec <path_or_url_to_openapi.json>{C.RESET}")
            return
        if not self.options["URL"]:
            print(f"{C.RED}set URL first — spec paths are resolved against it.{C.RESET}")
            return
        try:
            from endpoint_discovery import discover_endpoints, summarize
            endpoints = discover_endpoints(source)
        except Exception as e:
            print(f"{C.RED}[!] failed to parse spec: {e}{C.RESET}")
            return
        print(f"{C.GREEN}[+] {summarize(endpoints)}{C.RESET}")
        auth_endpoints = [e for e in endpoints if e.requires_auth]
        urls = [e.full_url(self.options["URL"]) for e in auth_endpoints]
        existing = [e.strip() for e in self.options["PROTECTED"].split(",") if e.strip()]
        merged = list(dict.fromkeys(existing + urls))
        self.options["PROTECTED"] = ",".join(merged)
        print(f"{C.GREEN}PROTECTED{C.RESET} now has {len(merged)} endpoint(s) "
              f"({len(urls)} from spec)")

    def do_back(self, arg):
        """back — leave current module context"""
        self.current_module = None
        self._refresh_prompt()

    def complete_use(self, text, line, begidx, endidx):
        return [m for m in MODULES if m.startswith(text)]

    # ---- set --------------------------------------------------------
    def do_set(self, arg):
        """set <OPTION> <value>"""
        parts = arg.strip().split(None, 1)
        if len(parts) != 2:
            print(f"{C.YELLOW}usage: set <OPTION> <value>{C.RESET}")
            return
        key, val = parts[0].upper(), parts[1]
        if key not in self.options:
            print(f"{C.RED}unknown option: {key}{C.RESET}  (URL, PROTECTED, BURST)")
            return
        self.options[key] = val
        print(f"{C.GREEN}{key}{C.RESET} => {val}")

    # ---- run --------------------------------------------------------
    def do_run(self, arg):
        """run — execute current module | run all — execute every module"""
        arg = arg.strip().lower()
        if not self.options["URL"]:
            print(f"{C.RED}URL is not set. set URL <base_url> first.{C.RESET}")
            return
        if self.started_at is None:
            self.started_at = datetime.now(timezone.utc)

        if arg == "all":
            for name in MODULES:
                self._run_module(name)
            return

        if not self.current_module:
            print(f"{C.RED}no module selected. use <module> first, or 'run all'.{C.RESET}")
            return
        self._run_module(self.current_module)

    do_exploit = do_run  # nod to msfconsole muscle memory

    def _run_module(self, name):
        m = MODULES[name]
        url = self.options["URL"]
        protected = [e.strip() for e in self.options["PROTECTED"].split(",") if e.strip()]
        burst = int(self.options["BURST"] or 20)

        print(f"{C.CYAN}[*]{C.RESET} running {name} ...")
        try:
            result = m["fn"](url, self.sess, protected, burst, self.options["TOKEN"], self.options["IDOR_PROBE"])
        except Exception as e:
            print(f"{C.RED}[!] module error: {e}{C.RESET}")
            return

        if name in BENCHMARK_MODULES:
            new_findings, bench = result
            self.benchmarks.append(bench)
            print(f"{C.BLUE}[b]{C.RESET} {bench.label}: p50={bench.p50_ms:.0f}ms "
                  f"p95={bench.p95_ms:.0f}ms max={bench.max_ms:.0f}ms "
                  f"n={bench.n} errors={bench.error_rate*100:.0f}%")
        else:
            new_findings = result

        self.checks_run.append(name.split("/")[-1])
        self.findings.extend(new_findings)

        if not new_findings:
            print(f"{C.GREEN}[+] no findings{C.RESET}")
        for f in new_findings:
            color = SEV_COLOR[f.severity]
            print(f"{C.RED}[!]{C.RESET} {color}{f.severity.label():<8}{C.RESET} {f.title}")

    # ---- report -------------------------------------------------------
    def do_report(self, arg):
        """report <output_path> — renders based on extension: .md, .html, or .pdf"""
        out = arg.strip() or "vritra-audit-report.md"
        if not self.options["URL"]:
            print(f"{C.RED}URL is not set.{C.RESET}")
            return
        finished_at = datetime.now(timezone.utc)
        started_at = self.started_at or finished_at
        protected = [e.strip() for e in self.options["PROTECTED"].split(",") if e.strip()]

        rpt = AuditReport(
            target=self.options["URL"],
            started_at=started_at,
            finished_at=finished_at,
            findings=self.findings,
            endpoints_tested=[self.options["URL"]] + protected,
            checks_run=list(dict.fromkeys(self.checks_run)),
            benchmarks=self.benchmarks,
        )

        ext = out.rsplit(".", 1)[-1].lower() if "." in out else "md"
        if ext == "html":
            from report_html import render_html
            with open(out, "w") as f:
                f.write(render_html(rpt, logo_path=self.options.get("LOGO") or None))
        elif ext == "pdf":
            from report_html import render_pdf
            render_pdf(rpt, out, logo_path=self.options.get("LOGO") or None)
        else:
            with open(out, "w") as f:
                f.write(render_markdown(rpt))

        print(f"{C.GREEN}[+] report ({ext}) written to {out}{C.RESET}  ({len(self.findings)} findings)")

    # ---- workspace reset ------------------------------------------
    def do_reset(self, arg):
        """reset — clear findings/benchmarks/checks_run for a fresh run against the same target"""
        self.findings = []
        self.benchmarks = []
        self.checks_run = []
        self.started_at = None
        print(f"{C.GREEN}[+] workspace cleared{C.RESET}")

    # ---- mass assignment — deliberately NOT a module, never swept up by 'run all' ----
    def do_mass_assign(self, arg):
        """mass_assign <METHOD> <url> <json_payload> — WRITES REAL DATA.
        Not included in any module list or 'run all'. Requires typed
        confirmation every time, separate from the tool's normal
        authorization check."""
        parts = arg.strip().split(None, 2)
        if len(parts) != 3:
            print(f"{C.YELLOW}usage: mass_assign <POST|PUT|PATCH> <url> <json_payload>{C.RESET}")
            print(f"{C.YELLOW}example: mass_assign POST https://api.example.com/users {{\"name\":\"test\"}}{C.RESET}")
            return
        method, url, payload_str = parts
        try:
            payload = json.loads(payload_str)
        except json.JSONDecodeError as e:
            print(f"{C.RED}invalid JSON payload: {e}{C.RESET}")
            return

        print(f"\n{C.RED}{C.BOLD}This sends a real {method.upper()} request to {url} and WRITES DATA.{C.RESET}")
        print(f"{C.DIM}Test records are tagged with '{mass_assignment_check.MARKER}' for cleanup, "
              f"but this is a real write, not a simulation.{C.RESET}\n")
        confirm = input("Type 'yes' to confirm you are authorized to write test data here: ").strip().lower()
        if confirm != "yes":
            print(f"{C.YELLOW}not confirmed — aborted.{C.RESET}")
            return

        new_findings = mass_assignment_check.check_mass_assignment(
            url, method, payload, self.sess, token=self.options["TOKEN"],
        )
        self.checks_run.append("mass_assignment")
        self.findings.extend(new_findings)
        if not new_findings:
            print(f"{C.GREEN}[+] no unauthorized fields accepted{C.RESET}")
        for f in new_findings:
            print(f"{C.RED}[!]{C.RESET} {SEV_COLOR[f.severity]}{f.severity.label():<8}{C.RESET} {f.title}")

    # ---- misc -----------------------------------------------------
    def do_banner(self, arg):
        print(BANNER)

    def do_exit(self, arg):
        """exit console"""
        print(f"{C.DIM}every stack has a weak point. see you next audit.{C.RESET}")
        return True

    do_quit = do_exit
    do_EOF = do_exit


if __name__ == "__main__":
    try:
        VritraConsole().cmdloop()
    except KeyboardInterrupt:
        print()
        sys.exit(0)
