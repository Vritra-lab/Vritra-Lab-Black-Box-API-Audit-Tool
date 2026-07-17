"""Core data model for Vritra audit findings."""
from dataclasses import dataclass, field
from enum import IntEnum
from datetime import datetime


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def label(self) -> str:
        return self.name

    def badge(self) -> str:
        return {
            Severity.INFO: "ℹ️ INFO",
            Severity.LOW: "🟡 LOW",
            Severity.MEDIUM: "🟠 MEDIUM",
            Severity.HIGH: "🔴 HIGH",
            Severity.CRITICAL: "🟣 CRITICAL",
        }[self]


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    endpoint: str
    description: str
    evidence: str
    recommendation: str
    category: str = "security"  # "security" or "performance"
    confidence: str = "confirmed"  # "confirmed" (directly observed) or "likely" (heuristic, worth manual verification)
    references: list[str] = field(default_factory=list)


@dataclass
class Benchmark:
    """A raw performance measurement, kept separate from Findings so the
    report can show benchmark data even when nothing crossed a severity
    threshold."""
    endpoint: str
    label: str
    p50_ms: float
    p95_ms: float
    max_ms: float
    n: int
    error_rate: float = 0.0


@dataclass
class AuditReport:
    target: str
    started_at: datetime
    finished_at: datetime
    findings: list[Finding]
    endpoints_tested: list[str]
    checks_run: list[str]
    benchmarks: list["Benchmark"] = field(default_factory=list)

    def findings_by_severity(self) -> dict[Severity, list[Finding]]:
        buckets: dict[Severity, list[Finding]] = {s: [] for s in reversed(list(Severity))}
        for f in self.findings:
            buckets[f.severity].append(f)
        return buckets

    def severity_counts(self) -> dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts
