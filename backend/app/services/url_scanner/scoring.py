"""Transparent 0-100 safety scoring derived from finding deductions."""

from __future__ import annotations

from .models import Finding

RISK_LEVELS: tuple[str, ...] = ("safe", "low", "moderate", "high", "critical")

# (minimum_score, risk_level) ordered from highest to lowest.
_RISK_THRESHOLDS: tuple[tuple[int, str], ...] = (
    (90, "safe"),
    (75, "low"),
    (55, "moderate"),
    (30, "high"),
    (0, "critical"),
)

_ACTION_BY_FINDING_ID: dict[str, str] = {
    "missing_https": (
        "Prefer the HTTPS version of the destination by typing the known official address directly."
    ),
    "ip_literal_host": (
        "Verify the organization behind the IP address independently before interacting with the link."
    ),
    "userinfo_at_symbol": (
        "Check the hostname after the '@' symbol; that is the actual destination the browser will use."
    ),
    "excessive_subdomains": (
        "Identify the real registered domain at the end of the hostname before trusting the page."
    ),
    "url_shortener": (
        "Preview or expand the shortened link through a trusted tool, or ask the sender for the full destination."
    ),
    "internationalized_domain": (
        "Inspect the punycode/decoded hostname carefully and prefer navigating to the organization's official site directly."
    ),
    "punycode_domain": (
        "Inspect the decoded meaning of the punycode hostname and navigate to the organization's official site directly."
    ),
    "mixed_script_hostname": (
        "Do not trust the visual spelling of this hostname; verify the organization through an official channel."
    ),
    "unusual_port": (
        "Confirm that the non-standard port is expected for this service before interacting with it."
    ),
    "single_label_hostname": (
        "Confirm whether this is a local/internal resource; do not treat it as a public organization website."
    ),
    "suspicious_keywords": (
        "Do not enter credentials or personal information unless you independently confirm the site's authenticity."
    ),
    "brand_impersonation_host": (
        "Navigate to the brand's official website directly instead of using this link."
    ),
    "brand_impersonation_path": (
        "Verify the host identity independently; a brand name in the path does not make the site official."
    ),
    "excessive_encoding": (
        "Decode the URL and inspect hidden characters or parameters before opening it."
    ),
    "long_url": (
        "Inspect the full URL and destination carefully before opening it."
    ),
}

_ACTION_BY_RISK_LEVEL: dict[str, str] = {
    "safe": (
        "No heuristic risk indicators were detected. Still verify the domain and context before "
        "entering credentials or making payments."
    ),
    "low": (
        "Be cautious and verify the destination through an official channel before sharing sensitive information."
    ),
    "moderate": (
        "Treat this link as unverified and do not submit passwords, payment details, or personal information."
    ),
    "high": (
        "Avoid opening this link or interacting with it; if it claims to be an organization you know, "
        "contact that organization through an official channel."
    ),
    "critical": (
        "Do not open or interact with this link. If it claims to be an organization you know, "
        "contact that organization through an official channel."
    ),
}


def classify_risk(score: int) -> str:
    for minimum, level in _RISK_THRESHOLDS:
        if score >= minimum:
            return level
    return "critical"


def compute_score(findings: list[Finding] | tuple[Finding, ...]) -> tuple[int, str, int]:
    """Return (safety_score, risk_level, total_deduction)."""
    total_deduction = sum(max(0, finding.deduction) for finding in findings)
    score = max(0, min(100, 100 - total_deduction))
    return score, classify_risk(score), total_deduction


def build_recommended_actions(findings: list[Finding] | tuple[Finding, ...], risk_level: str) -> list[str]:
    actions: list[str] = []
    seen: set[str] = set()

    for finding in findings:
        action = _ACTION_BY_FINDING_ID.get(finding.id)
        if action and action not in seen:
            seen.add(action)
            actions.append(action)

    level_action = _ACTION_BY_RISK_LEVEL.get(risk_level)
    if level_action and level_action not in seen:
        seen.add(level_action)
        actions.append(level_action)
    return actions
