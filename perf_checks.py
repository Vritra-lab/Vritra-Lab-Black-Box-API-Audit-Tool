"""
Passive-ish, black-box performance checks.

These make real requests (including a burst for concurrency testing) but
never at volumes intended to degrade the target — they're bounded by
default to levels appropriate for a scoped audit, not a load test. This
module works identically against Go, Node, Java, Rust, or anything else
speaking HTTP — it never touches source code, deploy config, or the
process itself. Everything is inferred from the wire.
"""
from __future__ import annotations
import time
import statistics
import concurrent.futures
import requests
from models import Finding, Severity, Benchmark

TIMEOUT = 10


def _timed_request(sess: requests.Session, url: str) -> tuple[float | None, int | None, int]:
    """Returns (elapsed_ms, status_code, content_length). elapsed_ms/status
    are None on failure."""
    start = time.perf_counter()
    try:
        r = sess.get(url, timeout=TIMEOUT)
        elapsed = (time.perf_counter() - start) * 1000
        return elapsed, r.status_code, len(r.content)
    except requests.RequestException:
        return None, None, 0


def _percentile(data: list[float], pct: float) -> float:
    if not data:
        return 0.0
    data = sorted(data)
    k = (len(data) - 1) * pct
    f, c = int(k), min(int(k) + 1, len(data) - 1)
    if f == c:
        return data[f]
    return data[f] + (data[c] - data[f]) * (k - f)


def check_latency(url: str, sess: requests.Session, n: int = 12) -> tuple[list[Finding], Benchmark]:
    """Sequential baseline latency — what a single real user experiences."""
    times, errors = [], 0
    for _ in range(n):
        elapsed, status, _ = _timed_request(sess, url)
        if elapsed is None or (status and status >= 500):
            errors += 1
        else:
            times.append(elapsed)

    p50 = _percentile(times, 0.50)
    p95 = _percentile(times, 0.95)
    pmax = max(times) if times else 0.0
    bench = Benchmark(endpoint=url, label="sequential baseline", p50_ms=p50,
                       p95_ms=p95, max_ms=pmax, n=n, error_rate=errors / n if n else 0)

    findings = []
    if p95 > 3000:
        sev = Severity.HIGH
    elif p95 > 1000:
        sev = Severity.MEDIUM
    elif p95 > 500:
        sev = Severity.LOW
    else:
        sev = None
    if sev:
        findings.append(Finding(
            check_id="PERF-LATENCY",
            title=f"Elevated response latency (p95 = {p95:.0f}ms)",
            severity=sev,
            endpoint=url,
            description=f"Across {n} sequential requests, p50={p50:.0f}ms, "
                         f"p95={p95:.0f}ms, max={pmax:.0f}ms. This is measured "
                         f"end-to-end from the client, so it includes network, "
                         f"queueing, and server processing time combined.",
            evidence=f"samples(ms)={[round(t) for t in times]}",
            recommendation="Profile the endpoint's server-side handler for slow "
                           "dependencies (DB queries, upstream calls, "
                           "serialization cost). If latency is network-bound, "
                           "consider a CDN/edge cache or regional deployment "
                           "closer to clients.",
            category="performance",
        ))
    if errors:
        findings.append(Finding(
            check_id="PERF-ERRORS",
            title=f"Errors observed under normal sequential load ({errors}/{n})",
            severity=Severity.HIGH,
            endpoint=url,
            description="A portion of ordinary, non-concurrent requests to this "
                         "endpoint failed or returned a 5xx status.",
            evidence=f"{errors} of {n} requests failed or returned 5xx",
            recommendation="Investigate error logs for this endpoint under "
                           "normal traffic; this indicates instability even "
                           "without concurrent load.",
            category="performance",
        ))
    return findings, bench


def check_concurrency(url: str, sess: requests.Session, concurrency: int = 10,
                       requests_per_worker: int = 3) -> tuple[list[Finding], Benchmark]:
    """Fires a bounded burst of concurrent requests and compares latency/error
    rate against what sequential latency alone would predict."""
    total = concurrency * requests_per_worker
    times: list[float] = []
    errors = 0

    def worker():
        local_times = []
        local_errors = 0
        for _ in range(requests_per_worker):
            elapsed, status, _ = _timed_request(sess, url)
            if elapsed is None or (status and status >= 500):
                local_errors += 1
            else:
                local_times.append(elapsed)
        return local_times, local_errors

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futures = [ex.submit(worker) for _ in range(concurrency)]
        for fut in concurrent.futures.as_completed(futures):
            local_times, local_errors = fut.result()
            times.extend(local_times)
            errors += local_errors

    p50 = _percentile(times, 0.50)
    p95 = _percentile(times, 0.95)
    pmax = max(times) if times else 0.0
    error_rate = errors / total if total else 0
    bench = Benchmark(endpoint=url, label=f"concurrent x{concurrency}",
                       p50_ms=p50, p95_ms=p95, max_ms=pmax, n=total,
                       error_rate=error_rate)

    findings = []
    if error_rate > 0.05:
        findings.append(Finding(
            check_id="PERF-CONC-ERRORS",
            title=f"Error rate rises under concurrent load ({error_rate*100:.0f}%)",
            severity=Severity.HIGH if error_rate > 0.25 else Severity.MEDIUM,
            endpoint=url,
            description=f"With {concurrency} concurrent workers sending "
                         f"{requests_per_worker} requests each ({total} total), "
                         f"{errors} failed or returned 5xx. This suggests the "
                         f"service has limited headroom for concurrent traffic "
                         f"— connection pool exhaustion, thread/worker "
                         f"starvation, or a downstream dependency (DB, cache) "
                         f"hitting its own limits are common causes.",
            evidence=f"{errors}/{total} requests failed under concurrency={concurrency}",
            recommendation="Check server-side connection pool sizes (DB, HTTP "
                           "clients to upstreams), worker/thread pool "
                           "configuration, and whether a downstream dependency "
                           "is the actual bottleneck. Load-test in a "
                           "non-production environment to find the real ceiling.",
            category="performance",
        ))
    elif p95 > 2500:
        findings.append(Finding(
            check_id="PERF-CONC-LATENCY",
            title=f"Latency degrades significantly under concurrent load (p95 = {p95:.0f}ms)",
            severity=Severity.MEDIUM,
            endpoint=url,
            description=f"Under {concurrency} concurrent workers, p95 latency "
                         f"rose to {p95:.0f}ms (compare against the sequential "
                         f"baseline in this report). This points to contention "
                         f"somewhere in the request path under load.",
            evidence=f"concurrency={concurrency}, p50={p50:.0f}ms, p95={p95:.0f}ms, max={pmax:.0f}ms",
            recommendation="Profile under load to find the contended resource "
                           "— common culprits are a single DB connection pool, "
                           "a global lock, or synchronous calls to a slow "
                           "upstream service.",
            category="performance",
        ))
    return findings, bench


def check_compression(url: str, sess: requests.Session) -> list[Finding]:
    try:
        r = sess.get(url, timeout=TIMEOUT, headers={"Accept-Encoding": "gzip, br"})
    except requests.RequestException:
        return []
    encoding = r.headers.get("Content-Encoding", "")
    content_len = int(r.headers.get("Content-Length", len(r.content) or 0))
    if not encoding and content_len > 5000:
        return [Finding(
            check_id="PERF-COMPRESSION",
            title="Response compression not used for a non-trivial payload",
            severity=Severity.LOW,
            endpoint=url,
            description=f"The server did not return a Content-Encoding header "
                         f"despite the client advertising gzip/br support, and "
                         f"the uncompressed response is {content_len} bytes. "
                         f"For text/JSON payloads this size, compression "
                         f"typically cuts transfer size substantially.",
            evidence=f"Accept-Encoding: gzip, br sent; Content-Encoding absent; "
                     f"body size = {content_len} bytes",
            recommendation="Enable gzip or brotli compression at the web "
                           "server / reverse proxy / CDN layer for text-based "
                           "responses above a small size threshold.",
            category="performance",
        )]
    return []


def check_caching_headers(url: str, sess: requests.Session) -> list[Finding]:
    try:
        r = sess.get(url, timeout=TIMEOUT)
    except requests.RequestException:
        return []
    headers_lower = {k.lower() for k in r.headers.keys()}
    if r.request.method == "GET" and not ({"cache-control", "etag", "last-modified"} & headers_lower):
        return [Finding(
            check_id="PERF-CACHING",
            title="No caching headers on a GET endpoint",
            severity=Severity.INFO,
            endpoint=url,
            description="This GET endpoint returned no Cache-Control, ETag, or "
                         "Last-Modified header. If the response content is "
                         "cacheable (doesn't vary per-request or per-user), "
                         "this is a missed opportunity to reduce load and "
                         "latency for repeat clients.",
            evidence=f"Response headers: {sorted(headers_lower)}",
            recommendation="If the response is cacheable, add appropriate "
                           "Cache-Control directives (and ETag/Last-Modified "
                           "for conditional requests). Skip this if the "
                           "endpoint is intentionally dynamic/user-specific.",
            category="performance",
        )]
    return []


def check_payload_size(url: str, sess: requests.Session, threshold_bytes: int = 500_000) -> list[Finding]:
    try:
        r = sess.get(url, timeout=TIMEOUT)
    except requests.RequestException:
        return []
    size = len(r.content)
    if size > threshold_bytes:
        return [Finding(
            check_id="PERF-PAYLOAD",
            title=f"Large response payload ({size/1000:.0f} KB)",
            severity=Severity.MEDIUM if size > 2_000_000 else Severity.LOW,
            endpoint=url,
            description=f"This endpoint returned {size} bytes in a single "
                         f"response. Large payloads increase latency, memory "
                         f"pressure on both client and server, and mobile "
                         f"data cost. Common causes: over-fetching (returning "
                         f"full objects when a summary would do), missing "
                         f"pagination, or N+1-style embedding of related data.",
            evidence=f"Content-Length observed: {size} bytes",
            recommendation="Consider pagination, field selection (sparse "
                           "fieldsets), or splitting this into a summary "
                           "endpoint plus a detail endpoint for cases that "
                           "need the full payload.",
            category="performance",
        )]
    return []


def check_ttfb_breakdown(url: str, sess: requests.Session, n: int = 5) -> list[Finding]:
    """Splits latency into time-to-first-byte (server processing + network
    RTT) vs. transfer time (downloading the body). This tells you WHERE the
    time goes without touching the server: high TTFB points at backend
    processing (slow query, slow upstream call); high transfer time
    relative to payload size points at bandwidth/compression, not backend
    logic. requests' Response.elapsed measures up to headers-parsed, which
    is effectively TTFB."""
    ttfbs, totals, sizes = [], [], []
    for _ in range(n):
        start = time.perf_counter()
        try:
            r = sess.get(url, timeout=TIMEOUT)
        except requests.RequestException:
            continue
        total = (time.perf_counter() - start) * 1000
        ttfb = r.elapsed.total_seconds() * 1000
        ttfbs.append(ttfb)
        totals.append(total)
        sizes.append(len(r.content))

    if not ttfbs:
        return []

    avg_ttfb = statistics.mean(ttfbs)
    avg_total = statistics.mean(totals)
    avg_size = statistics.mean(sizes)
    transfer_time = max(avg_total - avg_ttfb, 0)

    findings = []
    if avg_ttfb > 800:
        findings.append(Finding(
            check_id="PERF-TTFB",
            title=f"High time-to-first-byte ({avg_ttfb:.0f}ms)",
            severity=Severity.HIGH if avg_ttfb > 2000 else Severity.MEDIUM,
            endpoint=url,
            description=f"Average TTFB across {n} requests was "
                         f"{avg_ttfb:.0f}ms, out of {avg_total:.0f}ms total "
                         f"— meaning most of the latency happens before the "
                         f"server even starts sending a response. This "
                         f"points at backend processing time (a slow query, "
                         f"a slow upstream call, cold-start/warmup, or lock "
                         f"contention) rather than network transfer.",
            evidence=f"avg TTFB={avg_ttfb:.0f}ms, avg transfer={transfer_time:.0f}ms, "
                     f"avg total={avg_total:.0f}ms, avg body={avg_size:.0f} bytes (n={n})",
            recommendation="Profile the server-side handler for this route "
                           "specifically — this is a backend processing "
                           "problem, not a network or payload-size problem.",
            category="performance",
        ))
    elif transfer_time > 500 and avg_size > 100_000:
        findings.append(Finding(
            check_id="PERF-TRANSFER",
            title=f"Transfer time dominates latency for a {avg_size/1000:.0f}KB payload",
            severity=Severity.MEDIUM,
            endpoint=url,
            description=f"TTFB was only {avg_ttfb:.0f}ms but total time was "
                         f"{avg_total:.0f}ms — the extra {transfer_time:.0f}ms "
                         f"is spent transferring the response body "
                         f"({avg_size/1000:.0f}KB). This is a payload-size / "
                         f"bandwidth / compression problem, not a backend "
                         f"processing problem.",
            evidence=f"avg TTFB={avg_ttfb:.0f}ms, avg transfer={transfer_time:.0f}ms, avg body={avg_size:.0f} bytes",
            recommendation="Reduce payload size (pagination, field "
                           "selection) or ensure compression is enabled — "
                           "see the compression and payload-size findings "
                           "in this report if present.",
            category="performance",
        ))
    return findings


ALL_PERF_CHECKS = [
    "latency",
    "concurrency",
    "compression",
    "caching_headers",
    "payload_size",
    "ttfb_breakdown",
]


def run_all_perf_checks(url: str, sess: requests.Session, concurrency: int = 10) -> tuple[list[Finding], list[Benchmark]]:
    findings: list[Finding] = []
    benchmarks: list[Benchmark] = []

    lat_findings, lat_bench = check_latency(url, sess)
    findings += lat_findings
    benchmarks.append(lat_bench)

    conc_findings, conc_bench = check_concurrency(url, sess, concurrency=concurrency)
    findings += conc_findings
    benchmarks.append(conc_bench)

    findings += check_compression(url, sess)
    findings += check_caching_headers(url, sess)
    findings += check_payload_size(url, sess)
    findings += check_ttfb_breakdown(url, sess)

    return findings, benchmarks
