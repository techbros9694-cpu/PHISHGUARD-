"""Data structures shared by the URL scanner modules."""

from __future__ import annotations

from dataclasses import dataclass, field


IP_CLASS_CHOICES = frozenset({"private", "loopback", "link_local", "reserved", "public"})


@dataclass(frozen=True)
class ParsedURL:
    """Normalized, validated representation of a submitted URL.

    All analysis is performed on this snapshot. No network requests are made.
    """

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    unicode_hostname: str
    port: int | None
    explicit_port: bool
    had_explicit_scheme: bool
    path: str
    query: str
    fragment: str
    userinfo: str | None
    is_ip: bool
    ip_version: int | None
    ip_class: str | None  # one of: "private", "loopback", "link_local", "reserved", "public"
    host_labels: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Finding:
    """A single explainable indicator or informational observation."""

    id: str
    title: str
    category: str
    severity: str
    deduction: int
    evidence: str
    explanation: str
    assessment_type: str = "heuristic_indicator"


@dataclass(frozen=True)
class ScanResult:
    """Internal scan result prior to API response serialization."""

    parsed: ParsedURL
    findings: tuple[Finding, ...]
    safety_score: int
    risk_level: str
    total_deduction: int
    recommended_actions: tuple[str, ...]
