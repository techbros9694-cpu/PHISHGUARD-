"""URL validation and normalization.

This module is purely syntactic: it never resolves DNS records, visits URLs, or
downloads content.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import SplitResult, urlsplit

from .models import ParsedURL

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}
UNSUPPORTED_SCHEMES = {
    "about",
    "blob",
    "data",
    "file",
    "ftp",
    "ftps",
    "gopher",
    "javascript",
    "mailto",
    "sms",
    "tel",
    "vbscript",
    "ws",
    "wss",
}

_SCHEME_WITH_SLASHES_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
_SCHEME_LIKE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$", re.DOTALL)
_HOST_PORT_CANDIDATE_RE = re.compile(r"^\d+(?:[/?#]|$)")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_HOST_RE = re.compile(r"^[0-9.]+$")


class InvalidURLError(ValueError):
    """Raised when a submitted URL cannot be validated or normalized."""

    def __init__(self, message: str, code: str = "invalid_url") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


def _fail(message: str, code: str = "invalid_url") -> None:
    raise InvalidURLError(message, code)


def _prepare_input(raw: str) -> str:
    if not isinstance(raw, str):
        _fail("URL must be a string.", "invalid_type")

    url = raw.strip()
    if not url:
        _fail("URL must not be empty.", "empty_url")
    if len(url) > MAX_URL_LENGTH:
        _fail(
            f"URL exceeds the maximum supported length of {MAX_URL_LENGTH} characters.",
            "url_too_long",
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        _fail("URL contains control characters.", "control_characters")
    if any(char.isspace() for char in url):
        _fail("URL must not contain whitespace.", "whitespace")
    if "\\" in url:
        _fail("URL must not contain backslash characters.", "backslash")
    return url


def _apply_scheme(url: str) -> tuple[str, bool]:
    """Return (URL with scheme, whether the original input supplied a scheme)."""
    if _SCHEME_WITH_SLASHES_RE.match(url):
        scheme = _SCHEME_WITH_SLASHES_RE.match(url).group(1).lower()  # type: ignore[union-attr]
        if scheme not in ALLOWED_SCHEMES:
            _fail(
                f"Unsupported URL scheme '{scheme}'. Only http and https URLs are accepted.",
                "unsupported_scheme",
            )
        return url, True

    if url.startswith("//"):
        _fail("URL is missing a scheme (for example https://).", "missing_scheme")

    scheme_like = _SCHEME_LIKE_RE.match(url)
    if scheme_like:
        candidate_scheme = scheme_like.group(1).lower()
        remainder = scheme_like.group(2)

        # Distinguish host:port inputs (example.com:8080/path, localhost:3000)
        # from scheme-like inputs such as javascript:alert(1).
        if (
            candidate_scheme in ALLOWED_SCHEMES
            or re.match(r"^\d+(?:[/?#]|$)", remainder)
        ):
            if candidate_scheme in ALLOWED_SCHEMES:
                _fail(
                    "URL scheme must be followed by '://' and a hostname.",
                    "malformed_scheme",
                )
            return f"http://{url}", False

        if candidate_scheme in UNSUPPORTED_SCHEMES or "." not in candidate_scheme:
            _fail(
                f"Unsupported URL scheme '{candidate_scheme}'. Only http and https URLs are accepted.",
                "unsupported_scheme",
            )
        _fail(
            f"Malformed URL: '{candidate_scheme}:' is not a valid host:port or scheme.",
            "malformed_url",
        )

    # Scheme-less hostname/path input: assume http:// because HTTPS was not stated.
    return f"http://{url}", False


def _parse_parts(url: str) -> SplitResult:
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        _fail(f"Malformed URL: {exc}", "malformed_url")
    if not parts.netloc:
        _fail("URL is missing a hostname.", "missing_host")
    return parts


def _extract_userinfo(parts: SplitResult) -> str | None:
    if "@" not in parts.netloc:
        return None
    raw_userinfo = parts.netloc.rpartition("@")[0]
    return raw_userinfo or ""


def _validate_port(parts: SplitResult) -> tuple[int | None, bool]:
    has_explicit_port = False
    # Detect an explicit port without relying only on .port, which returns None
    # for absent ports and raises for malformed ones.
    host_port = parts.netloc.rpartition("@")[2]
    if host_port.startswith("["):
        closing = host_port.find("]")
        if closing == -1:
            _fail("Malformed IPv6 host in URL.", "malformed_url")
        after_bracket = host_port[closing + 1 :]
        if after_bracket.startswith(":"):
            has_explicit_port = True
    elif ":" in host_port:
        has_explicit_port = True

    try:
        port = parts.port
    except ValueError:
        _fail("URL contains an invalid port number.", "invalid_port")

    if has_explicit_port and port is None:
        _fail("URL contains an empty port component.", "invalid_port")
    if port is not None and not (1 <= port <= 65535):
        _fail("URL port must be between 1 and 65535.", "invalid_port")

    return port, has_explicit_port


def _classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Classify an IP address as private, loopback, link-local, reserved, or public.

    Returns one of: "private", "loopback", "link_local", "reserved", "public".
    This uses RFC 1918 definitions for private and checks loopback/link-local
    separately from TEST-NET reserved ranges.
    """
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_private:
        # ip.is_private also returns True for TEST-NET ranges (192.0.2.x,
        # 198.51.100.x, 203.0.113.x) which are reserved, not RFC 1918 private.
        # Exclude those.
        if ip.version == 4:
            if ip in ipaddress.IPv4Network("192.0.2.0/24") or \
               ip in ipaddress.IPv4Network("198.51.100.0/24") or \
               ip in ipaddress.IPv4Network("203.0.113.0/24"):
                return "reserved"
        return "private"
    if ip.version == 4:
        # Check for other reserved ranges not caught by is_private
        if ip in ipaddress.IPv4Network("224.0.0.0/4"):  # multicast
            return "reserved"
        if ip in ipaddress.IPv4Network("127.0.0.0/8"):  # already caught by loopback, but safety net
            return "loopback"
        if ip in ipaddress.IPv4Network("169.254.0.0/16"):  # link-local (already caught)
            return "link_local"
        if ip in ipaddress.IPv4Network("255.255.255.255/32"):  # broadcast
            return "reserved"
        if ip in ipaddress.IPv4Network("0.0.0.0/8"):  # default route
            return "reserved"
    return "public"


def _normalize_host(raw_host: str) -> tuple[str, bool, int | None, str | None]:
    """Return (normalized_host, is_ip, ip_version, ip_class)."""
    if not raw_host:
        _fail("URL is missing a hostname.", "missing_host")

    host = raw_host.lower()
    if host.endswith("."):
        host = host[:-1]
        if not host:
            _fail("URL hostname is invalid.", "invalid_host")

    if "%" in host:
        _fail("Percent-encoded hostnames are not supported.", "invalid_host")

    # IP literals (IPv4 or IPv6, IPv6 brackets removed by urlsplit.hostname).
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        ip_class = _classify_ip(ip)
        return ip.compressed, True, ip.version, ip_class

    # IDNA convert internationalized hostnames to ASCII/punycode.
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        _fail("URL hostname contains invalid internationalized characters.", "invalid_host")

    if not ascii_host or len(ascii_host) > 253:
        _fail("URL hostname is empty or too long.", "invalid_host")

    labels = ascii_host.split(".")
    if any(not label for label in labels):
        _fail("URL hostname contains an empty label.", "invalid_host")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        _fail("URL hostname contains invalid characters.", "invalid_host")

    if _NUMERIC_HOST_RE.match(ascii_host):
        _fail("URL contains an invalid IP address.", "invalid_host")

    return ascii_host, False, None, None


def normalize_url(raw: str) -> ParsedURL:
    """Validate and normalize a submitted URL without any network access."""
    prepared = _prepare_input(raw)
    url, had_explicit_scheme = _apply_scheme(prepared)
    parts = _parse_parts(url)

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        _fail(
            f"Unsupported URL scheme '{scheme}'. Only http and https URLs are accepted.",
            "unsupported_scheme",
        )

    raw_hostname = parts.hostname
    if not raw_hostname:
        _fail("URL is missing a hostname.", "missing_host")

    unicode_hostname = raw_hostname.lower()
    if unicode_hostname.endswith("."):
        unicode_hostname = unicode_hostname[:-1]

    port, has_explicit_port = _validate_port(parts)
    hostname, is_ip, ip_version, ip_class = _normalize_host(raw_hostname)
    userinfo = _extract_userinfo(parts)

    # Rebuild the authority deterministically.
    userinfo_prefix = f"{userinfo}@" if userinfo is not None else ""
    if is_ip and ip_version == 6:
        host_render = f"[{hostname}]"
    else:
        host_render = hostname

    default_port = 80 if scheme == "http" else 443
    port_suffix = f":{port}" if port is not None and port != default_port else ""

    path = parts.path or "/"
    query_suffix = f"?{parts.query}" if parts.query else ""
    fragment_suffix = f"#{parts.fragment}" if parts.fragment else ""

    normalized = (
        f"{scheme}://{userinfo_prefix}{host_render}{port_suffix}"
        f"{path}{query_suffix}{fragment_suffix}"
    )

    if len(normalized) > MAX_URL_LENGTH:
        _fail(
            f"Normalized URL exceeds the maximum supported length of {MAX_URL_LENGTH} characters.",
            "url_too_long",
        )

    host_labels = tuple(hostname.split(".")) if not is_ip else ()
    # ip_class is the 4th return value from _normalize_host
    return ParsedURL(
        original_url=prepared,
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        unicode_hostname=unicode_hostname,
        port=port,
        explicit_port=has_explicit_port,
        had_explicit_scheme=had_explicit_scheme,
        path=parts.path or "",
        query=parts.query,
        fragment=parts.fragment,
        userinfo=userinfo,
        is_ip=is_ip,
        ip_version=ip_version,
        ip_class=ip_class,
        host_labels=host_labels,
    )
