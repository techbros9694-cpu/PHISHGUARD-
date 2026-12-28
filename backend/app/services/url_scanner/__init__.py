"""Static URL phishing-detection engine."""

from .engine import scan_url
from .models import Finding, ParsedURL, ScanResult
from .validator import InvalidURLError, normalize_url

__all__ = [
    "Finding",
    "InvalidURLError",
    "ParsedURL",
    "ScanResult",
    "normalize_url",
    "scan_url",
]
