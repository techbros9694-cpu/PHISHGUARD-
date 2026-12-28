"""Pydantic request/response models for URL scanning."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.services.url_scanner import ScanResult

RiskLevel = Literal["safe", "low", "moderate", "high", "critical"]
Severity = Literal["low", "medium", "high", "critical"]


class UrlScanRequest(BaseModel):
    url: str = Field(
        ...,
        description="The URL to analyze statically. The URL is never visited or downloaded.",
        examples=["https://www.example.com/login"],
    )


class FindingResponse(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    assessment_type: Literal["heuristic_indicator", "informational"] = "heuristic_indicator"
    deduction: int = Field(ge=0, le=100)
    evidence: str
    explanation: str


class UrlScanResponse(BaseModel):
    scan_type: Literal["url"] = "url"
    original_url: str
    normalized_url: str
    safety_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    total_deduction: int = Field(ge=0)
    assessment_type: Literal["static_heuristic_analysis"] = "static_heuristic_analysis"
    confirmed_threat: bool = False
    findings: list[FindingResponse]
    recommended_actions: list[str]
    disclaimer: str

    @classmethod
    def from_result(cls, result: ScanResult) -> "UrlScanResponse":
        return cls(
            original_url=result.parsed.original_url,
            normalized_url=result.parsed.normalized_url,
            safety_score=result.safety_score,
            risk_level=result.risk_level,
            total_deduction=result.total_deduction,
            findings=[
                FindingResponse(
                    id=finding.id,
                    title=finding.title,
                    category=finding.category,
                    severity=finding.severity,  # type: ignore[arg-type]
                    assessment_type=finding.assessment_type,  # type: ignore[arg-type]
                    deduction=finding.deduction,
                    evidence=finding.evidence,
                    explanation=finding.explanation,
                )
                for finding in result.findings
            ],
            recommended_actions=list(result.recommended_actions),
            disclaimer=DISCLAIMER,
        )


DISCLAIMER = (
    "This result is based solely on static heuristics applied to the URL text. "
    "PHISHGUARD did not visit the URL, download content, resolve DNS, check domain age, "
    "or query threat-intelligence/reputation services. Findings are heuristic indicators, "
    "not confirmed threats; verify independently before acting."
)
