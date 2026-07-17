# Vritra Lab — Black-Box API Audit Tool

*Every stack has a weak point. We find yours.*

## Getting Started

```bash
# Dependencies (just requests for basic operation)
pip install requests

# Quick audit against any API (no auth needed for public endpoints)
python3 audit.py --url https://api.example.com --out report.md

# Full audit with auth token, protected endpoints, and HTML report
python3 audit.py --url https://api.example.com \
  --auth-token "eyJhbGciOi..." \
  --protected https://api.example.com/admin,https://api.example.com/users \
  --format html --logo vritra-logo.jpg --out report.html

# Public-source recon — no traffic sent to target, no authorization needed
python3 recon.py --domain example.com --out recon-report.md

# Interactive console (recon-ng / msfconsole style)
python3 vritra_framework.py
```

---

A command-line and console tool that audits a live API for security and
performance issues **without ever touching source code, deployment
configuration, or infrastructure**. Every finding is derived purely from
requests and responses on the wire, which is what makes it work identically
whether the target is written in Go, Node, Java, Rust, or anything else
that speaks HTTP. It produces a severity-ranked report — as plain
Markdown, or as a branded HTML/PDF client deliverable — in Vritra Lab's
audit format.

This document covers the philosophy, full architecture, every check the
tool runs, both interfaces (CLI and interactive console), the safety model
around the one check that writes data, and how to extend it.

This package actually ships **two tools**:

- **`audit.py` / `vritra_framework.py`** — the black-box audit tool
  covered in most of this document. Sends real traffic directly at a
  target. Requires authorization.
- **`recon.py`** — a free, public-source-only reconnaissance tool. Covered
  in its own section below. Never sends anything to the target's own
  infrastructure, so it needs no authorization and is safe to run against
  any company domain — which is what makes it useful as a pre-engagement
  lead-generation tool: hand a prospect a free report on what's already
  public about them, then offer the paid audit for anything that needs to
  actually touch their live systems.

---

## Vritra Recon — public-source reconnaissance

```mermaid
graph TB
    CLI["recon.py --domain example.com"] --> S1
    CLI --> S2
    CLI --> S3
    CLI --> S4

    S1["subdomain_recon.py<br/>queries crt.sh"] -->|"public CT logs"| CT[(Certificate<br/>Transparency Logs)]
    S2["dns_recon.py<br/>queries public DNS"] -->|"SPF/DMARC TXT"| DNS[(Public DNS)]
    S3["github_recon.py<br/>queries GitHub search"] -->|"code search API"| GH[(GitHub's own<br/>public search)]
    S4["bucket_recon.py<br/>guesses bucket names"] -->|"existence check only"| Cloud[(AWS S3 /<br/>Google Cloud Storage)]

    S1 --> Models["models.py<br/>same Finding/AuditReport<br/>as the audit tool"]
    S2 --> Models
    S3 --> Models
    S4 --> Models

    Models --> Render["report.py / report_html.py<br/>title='Vritra Recon —<br/>Public Attack Surface Report'"]
    Render --> Out([md / html / pdf])

    style CT fill:#1b1b1b,color:#fff
    style DNS fill:#1b1b1b,color:#fff
    style GH fill:#1b1b1b,color:#fff
    style Cloud fill:#1b1b1b,color:#fff
```

Note what's conspicuously absent from that diagram: an arrow to the
target's own servers. Every data source is a public, third-party service.
That's the entire reason this tool needs no authorization gate — there's
nothing to authorize.

### What it checks

| Check | Source | What it catches |
|---|---|---|
| `subdomains` | crt.sh (certificate transparency) | Every subdomain a public cert was ever issued for, including forgotten dev/staging/admin ones |
| `email_security` | Public DNS (SPF/DMARC TXT records) | Missing or weak SPF/DMARC — directly enables domain spoofing for phishing |
| `github_leaks` | GitHub public code search | Employees committing `.env` files, API keys, or internal URLs to public repos |
| `cloud_storage` | AWS S3 / GCS public endpoints | Publicly listable buckets matching common naming patterns for the company |

```bash
pip install requests pyyaml weasyprint dnspython

python3 recon.py --domain example.com --out recon-report.md

# with a GitHub token (raises search rate limit 10/min -> 30/min)
python3 recon.py --domain example.com --github-token ghp_xxx \
  --format pdf --logo vritra-logo.jpg --out recon-report.pdf
```

| Flag | Purpose |
|---|---|
| `--domain` | Domain to research (required) |
| `--company-slug` | Override for cloud bucket name guessing (default: derived from domain) |
| `--github-token` | Personal access token — raises GitHub search rate limit |
| `--skip` | Comma-separated checks to skip |
| `--format` | md (default) / html / pdf |
| `--logo` | Embedded logo for html/pdf |
| `--out` | Output path |

Findings reuse the exact same `Finding`/`AuditReport`/`Severity` model and
the exact same Markdown/HTML/PDF renderers as the audit tool — `recon.py`
just calls `render_markdown()`/`render_html()`/`render_pdf()` with a
different `title` and `tagline` ("Vritra Recon — Public Attack Surface
Report" / "Here's what's already public about you."), so both products
produce reports with identical formatting and severity/confidence
handling, no duplicated rendering logic.

---



## Table of contents

1. [Philosophy](#philosophy)
2. [Architecture overview](#architecture-overview)
3. [Data flow, end to end](#data-flow-end-to-end)
4. [Data model](#data-model)
5. [Check catalog](#check-catalog)
6. [The safety model](#the-safety-model)
7. [Two interfaces](#two-interfaces)
8. [Report formats](#report-formats)
9. [Module registry (console)](#module-registry-console)
10. [File reference](#file-reference)
11. [Extending the tool](#extending-the-tool)
12. [Roadmap](#roadmap)
13. [Authorization](#authorization)

---

## Philosophy

Three rules the tool is built around, in order of importance:

1. **Black-box or nothing.** If a check needs source code, a shell on the
   box, or deploy config to answer a question, it doesn't belong in this
   tool — it belongs in a manual review. Everything here has to be
   derivable from an HTTP request and its response.
2. **Passive by default, write access is the rare exception.** Every check
   except one (`mass_assignment`) never sends anything a normal client
   wouldn't send. The one exception is architecturally isolated — see
   [The safety model](#the-safety-model).
3. **The report is the product.** Scanning code is invisible to the
   client. What they see is the Markdown/HTML/PDF report, so severity
   ranking, confidence levels, and evidence formatting matter as much as
   check coverage.

---

## Architecture overview

```mermaid
graph TB
    subgraph Interfaces
        CLI["audit.py<br/>(one-shot CLI)"]
        Console["vritra_framework.py<br/>(interactive console)"]
    end

    subgraph "Discovery"
        Spec["endpoint_discovery.py<br/>OpenAPI/Swagger parsing"]
    end

    subgraph "Check Modules"
        Sec["checks.py<br/>13 security checks"]
        Perf["perf_checks.py<br/>6 performance checks"]
        TLS["tls_checks.py<br/>TLS handshake inspection"]
        JWT["jwt_checks.py<br/>JWT structural analysis"]
        Access["access_control_checks.py<br/>auth bypass + IDOR"]
        Mass["mass_assignment_check.py<br/>writes data, gated separately"]
    end

    subgraph "Data Model"
        Models["models.py<br/>Finding, Benchmark, Severity, AuditReport"]
    end

    subgraph "Report Renderers"
        MD["report.py<br/>Markdown renderer"]
        HTML["report_html.py<br/>Branded HTML + WeasyPrint PDF"]
    end

    subgraph Output
        OutMD[".md report"]
        OutHTML[".html report"]
        OutPDF[".pdf report"]
    end

    CLI --> Spec
    Console --> Spec
    CLI --> Sec
    CLI --> Perf
    CLI --> TLS
    CLI --> JWT
    CLI --> Access
    Console --> Sec
    Console --> Perf
    Console --> TLS
    Console --> JWT
    Console --> Access
    CLI -. "explicit opt-in only" .-> Mass
    Console -. "dedicated command, never in run all" .-> Mass

    Spec -->|"auto-populates protected endpoints"| Sec

    Sec --> Models
    Perf --> Models
    TLS --> Models
    JWT --> Models
    Access --> Models
    Mass --> Models

    Models --> MD --> OutMD
    Models --> HTML --> OutHTML
    HTML --> OutPDF

    style Mass fill:#c1121f,color:#fff
    style Models fill:#1b1b1b,color:#fff
```

Every check module is a set of plain functions that take a URL (and
sometimes a session, token, or protected-endpoint list) and return
`list[Finding]`. Nothing shares state between checks — each one opens its
own request(s), reads the response, and returns immediately. This is what
lets both interfaces (CLI and console) call the exact same functions
without duplicating logic.

---

## Data flow, end to end

```mermaid
flowchart TD
    Start([python3 audit.py --url ...]) --> Auth{"-y flag set?"}
    Auth -->|no| Prompt["Print authorization warning,<br/>require typed 'yes'"]
    Auth -->|yes| Resolve
    Prompt -->|confirmed| Resolve
    Prompt -->|declined| Abort([Exit 1])

    Resolve["Resolve protected endpoints:<br/>--protected plus --spec"] --> RunSec

    RunSec["Run security checks<br/>(checks.py, run_all_checks)"] --> RunTLS
    RunTLS["TLS handshake inspection<br/>(if https://)"] --> RunJWT
    RunJWT{"--auth-token provided?"}
    RunJWT -->|yes| JWTCheck["Decode + analyze JWT<br/>(no signature verification)"]
    RunJWT -->|no| RunBypass
    JWTCheck --> RunBypass

    RunBypass{"protected endpoints exist?"}
    RunBypass -->|yes| BypassCheck["auth_bypass:<br/>path/header/method tricks"]
    RunBypass -->|no| RunIDOR
    BypassCheck --> RunIDOR

    RunIDOR{"--idor-probe provided?"}
    RunIDOR -->|yes| IDORCheck["Walk adjacent IDs<br/>with same token"]
    RunIDOR -->|no| RunPerf
    IDORCheck --> RunPerf

    RunPerf["Run performance checks<br/>(perf_checks.py)"] --> MassGate

    MassGate{"mass-assignment-url AND<br/>i-understand-this-writes-data?"}
    MassGate -->|both set| MassConfirm["Print explicit write warning,<br/>require SECOND typed 'yes'"]
    MassGate -->|either missing| Assemble
    MassConfirm -->|confirmed| MassRun["Send tagged POST/PUT/PATCH<br/>with privilege fields"]
    MassConfirm -->|declined| Assemble
    MassRun --> Assemble

    Assemble["Assemble AuditReport"] --> Format{"--format?"}
    Format -->|md| RenderMD["render_markdown()"]
    Format -->|html| RenderHTML["render_html()"]
    Format -->|pdf| RenderPDF["render_pdf() via WeasyPrint"]

    RenderMD --> Write([Write report file])
    RenderHTML --> Write
    RenderPDF --> Write
    Write --> End([Print summary, exit 0])

    style MassGate fill:#c1121f,color:#fff
    style MassConfirm fill:#c1121f,color:#fff
    style MassRun fill:#c1121f,color:#fff
```

---

## Data model

```mermaid
classDiagram
    class Severity {
        <<enum>>
        INFO = 0
        LOW = 1
        MEDIUM = 2
        HIGH = 3
        CRITICAL = 4
        +label() str
        +badge() str
    }

    class Finding {
        +check_id: str
        +title: str
        +severity: Severity
        +endpoint: str
        +description: str
        +evidence: str
        +recommendation: str
        +category: str
        +confidence: str
        +references: list
    }

    class Benchmark {
        +endpoint: str
        +label: str
        +p50_ms: float
        +p95_ms: float
        +max_ms: float
        +n: int
        +error_rate: float
    }

    class AuditReport {
        +target: str
        +started_at: datetime
        +finished_at: datetime
        +findings: list
        +benchmarks: list
        +endpoints_tested: list
        +checks_run: list
        +findings_by_severity() dict
        +severity_counts() dict
    }

    AuditReport "1" *-- "many" Finding
    AuditReport "1" *-- "many" Benchmark
    Finding "1" --> "1" Severity
```

`category` is `"security"` or `"performance"` — used to split the report
into two sections. `confidence` is `"confirmed"` (directly observed
behavior) or `"likely"` (heuristic signal worth a manual check) —
surfaced per-finding and summarized in the executive summary so a report
never overstates certainty.

---

## Check catalog

### Security (15 checks: 14 read-only + 1 gated write)

| Check | Module | What it catches | Confidence |
|---|---|---|---|
| `https_enforced` | checks.py | API served over plain HTTP | confirmed |
| `security_headers` | checks.py | Missing HSTS/CSP/X-Frame-Options, wildcard CORS + credentials, version-leaking headers | confirmed |
| `exposed_debug_paths` | checks.py | Public `/.env`, `/.git/config`, `/actuator`, `/swagger.json`, etc. — baseline-diffed against a guaranteed-404 path so catch-all routers don't false-positive | confirmed |
| `unauthenticated_access` | checks.py | Endpoints (hand-listed or spec-derived) that should require auth but don't | confirmed |
| `verbose_errors` | checks.py | Stack traces leaking on nonexistent routes | confirmed |
| `rate_limiting` | checks.py | No throttling under a request burst | confirmed |
| `http_methods` | checks.py | Legacy risky methods enabled (TRACE/TRACK/CONNECT) | confirmed |
| `cookie_flags` | checks.py | Cookies missing Secure/HttpOnly/SameSite | confirmed |
| `open_redirect` | checks.py | Common redirect params reflecting an external canary host unsanitized | confirmed |
| `reflected_input` | checks.py | Benign marker reflected unescaped in HTML — precondition for XSS | likely |
| `graphql_introspection` | checks.py | Schema exposure via a standard, read-only introspection query | confirmed |
| `tls` | tls_checks.py | Weak protocol version, self-signed cert, cert expiry/near-expiry — real socket-level handshake | confirmed |
| `jwt_structure` | jwt_checks.py | `alg:none`, missing/absurd expiry, sensitive claims in plaintext payload — decoded locally, never signature-verified | confirmed/likely |
| `auth_bypass` | access_control_checks.py | Path mutations, spoofable headers, HEAD-method gaps on endpoints that correctly reject plain unauthenticated GET | confirmed |
| `idor` | access_control_checks.py | Adjacent resource IDs readable with a token authorized for only one of them | likely |
| `mass_assignment` | mass_assignment_check.py | Unauthorized fields (`isAdmin`, `role`, etc.) silently accepted — the only check that writes data, opt-in only | confirmed |

### Performance (6 checks, all read-only, all bounded)

| Check | What it catches |
|---|---|
| `latency` | Sequential baseline p50/p95/max response time |
| `concurrency` | Error rate / latency degradation under a bounded concurrent burst — surfaces connection-pool exhaustion, contention |
| `compression` | Missing gzip/br on non-trivial payloads |
| `caching_headers` | Missing Cache-Control/ETag/Last-Modified on GET endpoints |
| `payload_size` | Oversized responses — possible over-fetching, missing pagination |
| `ttfb_breakdown` | Splits latency into time-to-first-byte vs. transfer time — tells you whether it's a backend processing problem or a payload/bandwidth problem, without touching the server |

Every performance check that produces a number also feeds a **Benchmark**
into the report regardless of whether it crossed a severity threshold —
useful as a regression baseline for a repeat engagement with the same
client.

---

## The safety model

Mass assignment is the one check that sends a real, state-changing
request. It's isolated from the rest of the tool at every level:

```mermaid
sequenceDiagram
    actor Operator
    participant CLI as audit.py
    participant Gate as Safety Gate
    participant Target as Target API

    Operator->>CLI: --mass-assignment-url X
    Note over CLI: NOT in ALL_CHECKS.<br/>NOT in run_all_checks.<br/>NOT reachable via "run all" in console.

    CLI->>Gate: mass_assignment_url is set
    Gate->>Gate: is i-understand-this-writes-data set?

    alt flag missing
        Gate-->>Operator: print warning, SKIP, zero requests sent
    else flag present
        Gate-->>Operator: print exact target, method, MARKER tag
        Gate->>Operator: require typed "yes" (separate from<br/>the tool's normal authorization prompt)
        alt not confirmed
            Operator-->>Gate: anything else
            Gate-->>Operator: "not confirmed, aborted", zero requests sent
        else confirmed
            Operator->>Gate: "yes"
            Gate->>Target: POST/PUT/PATCH with privilege field,<br/>VRITRA_AUDIT_TEST-tagged payload
            Target-->>Gate: response
            Gate->>CLI: Finding if privilege field was echoed back
        end
    end
```

Concretely, in code, this means:

- `ALL_CHECKS` (in `checks.py`) never includes `mass_assignment` — it
  can't be swept in by `--skip` logic or accidentally enabled
- `run_all_checks()` never calls it
- in the console, it's `do_mass_assign`, a dedicated `cmd.Cmd` command, not
  an entry in `MODULES` — so it's structurally unreachable from `run all`
- every payload field it writes is tagged with the literal string
  `VRITRA_AUDIT_TEST` so a client can find and delete test records
  afterward
- it never auto-discovers a target endpoint from the OpenAPI spec the way
  `unauthenticated_access` does — you must name the exact URL yourself

---

## Two interfaces

### CLI (audit.py) — one command, one report

```bash
python3 audit.py --url https://api.example.com \
  --spec https://api.example.com/openapi.json \
  --auth-token "eyJhbGciOi..." \
  --idor-probe https://api.example.com/orders/1042 \
  --format pdf --logo vritra-logo.jpg \
  --out report.pdf
```

Full flag reference:

| Flag | Purpose |
|---|---|
| `--url` | Base URL (required) |
| `--protected` | Comma-separated endpoints expected to require auth |
| `--spec` | OpenAPI/Swagger path or URL — auto-discovers endpoints + auth requirements |
| `--max-spec-endpoints` | Cap on spec-discovered endpoints actually tested (default 25) |
| `--auth-token` | Bearer/JWT for jwt_structure, idor, and header-based checks |
| `--idor-probe` | A real endpoint URL containing an ID your token owns |
| `--idor-spread` | How many IDs above/below to test (default 2) |
| `--burst` | Requests for rate-limit check / concurrency level |
| `--skip` | Comma-separated check names to disable |
| `--security-only` / `--perf-only` | Run only one category |
| `--format` | md (default) / html / pdf |
| `--logo` | Image path embedded in html/pdf reports |
| `--mass-assignment-url` / `--mass-assignment-method` / `--mass-assignment-payload` | Mass assignment target (needs the flag below too) |
| `--i-understand-this-writes-data` | Required in addition to the above to actually run it |
| `-y` / `--yes` | Skip the (read-only) authorization prompt — does not skip the mass-assignment confirmation |

### Console (vritra_framework.py) — recon-ng-style

```
vritra > set URL https://api.example.com
vritra > spec https://api.example.com/openapi.json
vritra > set TOKEN eyJhbGciOi...
vritra > set IDOR_PROBE https://api.example.com/orders/1042
vritra > show modules
vritra > run all
vritra > show findings
vritra > mass_assign POST https://api.example.com/users {"name":"test"}
vritra > report client-report.pdf
```

Commands: `show modules|options|findings`, `use <module>`, `back`,
`set <OPTION> <value>`, `spec <path_or_url>`, `run` / `run all`, `reset`,
`report <path>` (extension picks the renderer), `mass_assign <METHOD>
<url> <json>` (separate confirmation every time), `banner`, `exit`.

Console options: `URL`, `PROTECTED`, `BURST`, `TOKEN`, `LOGO`,
`IDOR_PROBE`.

---

## Report formats

```mermaid
graph LR
    Findings["Finding + Benchmark objects<br/>(identical for all formats)"] --> MD[Markdown]
    Findings --> HTML[Branded HTML]
    HTML -->|WeasyPrint| PDF[Branded PDF]

    MD -->|"plain text, good for<br/>handing to engineers"| Use1[Internal review]
    HTML -->|"logo, colors, callout,<br/>print-safe CSS"| Use2[Client deliverable]
    PDF -->|"same template,<br/>zero duplicated layout code"| Use3[Client deliverable]
```

The HTML/PDF report adds, on top of the same underlying findings:

- Vritra Lab masthead with embedded logo (base64, self-contained file —
  safe to email, no broken image links) and the tagline
- **"If you fix nothing else, fix these first"** — a callout right after
  the executive summary auto-selecting the top 3 findings (severity
  first, confirmed over heuristic, security over performance on ties)
- Color-coded severity badges, confidence tags, print-optimized CSS
  (finding cards don't split mid-card across PDF pages)

PDF is generated by rendering the HTML template through WeasyPrint, not a
separate manually-laid-out PDF path — one template, two output formats,
nothing to keep in sync.

---

## Module registry (console)

```mermaid
graph TD
    subgraph "recon"
        R1[https_enforced]
        R2[security_headers]
        R3[exposed_debug_paths]
        R4[verbose_errors]
        R5[http_methods]
        R6[cookie_flags]
        R7[tls]
        R8[open_redirect]
        R9[reflected_input]
        R10[graphql_introspection]
        R11[jwt_structure]
    end
    subgraph "access"
        A1[unauthenticated_access]
        A2[auth_bypass]
        A3[idor]
    end
    subgraph "dos"
        D1[rate_limiting]
    end
    subgraph "perf"
        P1[latency]
        P2[concurrency]
        P3[compression]
        P4[caching_headers]
        P5[payload_size]
    end
    subgraph "outside the module system"
        M["mass_assign command<br/>not a module, never in run all"]
    end

    style M fill:#c1121f,color:#fff
```

`run all` iterates every entry in `MODULES` — `mass_assign` is
deliberately not one of them.

---

## File reference

| File | Role |
|---|---|
| `audit.py` | One-shot CLI entry point |
| `vritra_framework.py` | Interactive console (cmd.Cmd-based) |
| `checks.py` | Core security checks + ALL_CHECKS + run_all_checks() |
| `perf_checks.py` | Performance checks + ALL_PERF_CHECKS + run_all_perf_checks() |
| `tls_checks.py` | Real TLS handshake inspection |
| `jwt_checks.py` | JWT structural analysis (no signature verification) |
| `access_control_checks.py` | auth_bypass + idor (both read-only) |
| `mass_assignment_check.py` | The one write-capable check, isolated |
| `endpoint_discovery.py` | OpenAPI 3.x / Swagger 2.0 parsing |
| `models.py` | Finding, Benchmark, Severity, AuditReport |
| `report.py` | Markdown renderer + select_priority_findings() (shared with HTML) |
| `report_html.py` | Branded HTML renderer + WeasyPrint PDF export |
| `vritra-logo.jpg` | Default mark for branded reports |

---

## Extending the tool

Every check is a plain function returning `list[Finding]` (or
`(list[Finding], Benchmark)` for the two benchmark-producing perf checks).

```mermaid
flowchart LR
    A["Write the function.<br/>Tag category + honest confidence."] --> B["Add to ALL_CHECKS<br/>or ALL_PERF_CHECKS"]
    B --> C["Register in MODULES<br/>in vritra_framework.py"]
    C --> D["Add a line to<br/>CHECK_DESCRIPTIONS in report.py"]
    D --> E["Markdown and HTML/PDF<br/>both pick it up automatically"]
```

Rule of thumb for `confidence`: `"confirmed"` only if the finding is
directly observed behavior (a header is present or absent, a status code
is what it is). `"likely"` if it's a heuristic that needs a human to
confirm (reflected input might not be exploitable in every context;
adjacent-ID access might return data for the same conceptual empty
resource rather than a real other user's data).

If the new check writes data, don't add it to `ALL_CHECKS` — follow the
`mass_assignment_check.py` pattern instead: isolated module, explicit
opt-in flag, its own confirmation prompt, marker-tagged payloads.

---

## Roadmap

Ideas that would extend this further, roughly in order of leverage:

- **Regression tracking** — save findings from run N as JSON, diff against
  a later run of the same target: "3 of 5 critical findings resolved, 2
  remain, 1 new issue introduced." Strongest reason for a client to
  re-engage.
- **Retry/confirm before reporting** — re-run CRITICAL/HIGH findings once
  more before finalizing, to kill any remaining flakiness-driven false
  positives.
- **HTML/PDF cover-page summary** for very large reports (many endpoints
  tested via --spec).
- **Business-logic checks** — this is the real ceiling for black-box
  automation; anything past this needs a human who understands what the
  API is for, not just how it responds.

---

## Authorization

Only run this against systems you own or have explicit written
authorization to test. The tool sends real traffic — including an
intentionally-unauthenticated burst, a concurrency burst, and (only with
explicit separate opt-in) real writes for the mass assignment check.
Bounded and largely non-destructive by design, but it is still traffic and
data you need permission to send. `audit.py` prompts for confirmation
unless you pass `-y`; that flag never applies to the mass assignment
confirmation, which is always separate and always required.
