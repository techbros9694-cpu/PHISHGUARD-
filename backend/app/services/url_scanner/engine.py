"""Public entry point for static URL scanning."""

from __future__ import annotations

from .heuristics import URLHeuristicAnalyzer
from .models import ScanResult
from .scoring import build_recommended_actions, compute_score
from .validator import normalize_url


def scan_url(raw_url: str) -> ScanResult:
    """Validate, normalize, and statically analyze a URL.

    Raises:
        InvalidURLError: if the input is malformed or uses an unsupported scheme.
    """
    parsed = normalize_url(raw_url)
    findings = URLHeuristicAnalyzer(parsed).analyze()
    score, risk_level, total_deduction = compute_score(findings)
    actions = build_recommended_actions(findings, risk_level)
    return ScanResult(
        parsed=parsed,
        findings=tuple(findings),
        safety_score=score,
        risk_level=risk_level,
        total_deduction=total_deduction,
        recommended_actions=tuple(actions),
    )
