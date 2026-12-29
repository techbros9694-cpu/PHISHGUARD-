"""Static, explainable URL heuristics.

Only the submitted URL string is inspected. This module performs no DNS
resolution, HTTP requests, content downloads, or threat-intelligence lookups.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

from .models import Finding, ParsedURL

SHORTENER_DOMAINS = frozenset(
    {
        "adf.ly",
        "bc.vc",
        "bit.do",
        "bit.ly",
        "buff.ly",
        "clck.ru",
        "cutt.ly",
        "db.tt",
        "goo.gl",
        "is.gd",
        "ity.im",
        "korte.link",
        "lnkd.in",
        "me2.kr",
        "ow.ly",
        "qps.ru",
        "qr.ae",
        "rb.gy",
        "rebrand.ly",
        "s.id",
        "shorte.st",
        "shorturl.at",
        "shrtco.de",
        "soo.gd",
        "surl.li",
        "t.co",
        "t.ly",
        "tiny.cc",
        "tinyurl.com",
        "u.to",
        "urlz.fr",
        "v.gd",
        "x.co",
        "9qr.de",
    }
)

SUSPICIOUS_KEYWORDS = frozenset(
    {
        "account",
        "alert",
        "auth",
        "authenticate",
        "banking",
        "billing",
        "confirm",
        "confirmation",
        "credit",
        "debit",
        "invoice",
        "kyc",
        "limited",
        "login",
        "logon",
        "otp",
        "password",
        "passwd",
        "payment",
        "recover",
        "recovery",
        "restore",
        "secure",
        "security",
        "signin",
        "suspend",
        "suspended",
        "unlock",
        "update",
        "validate",
        "verification",
        "verify",
        "wallet",
    }
)

# Brand -> official registrable domains operated by that brand.
# This is a small, static allowlist used only to detect brand names placed on
# unrelated hostnames; it is not a reputation service.
BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.ca"),
    "apple": ("apple.com", "icloud.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "dropbox": ("dropbox.com",),
    "facebook": ("facebook.com", "fb.com"),
    "flipkart": ("flipkart.com",),
    "github": ("github.com",),
    "google": ("google.com", "google.co.in", "gmail.com", "youtube.com"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "instagram": ("instagram.com",),
    "linkedin": ("linkedin.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"),
    "netflix": ("netflix.com",),
    "paypal": ("paypal.com", "paypal.me"),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "telegram": ("telegram.org", "t.me"),
    "whatsapp": ("whatsapp.com",),
}

_MAX_LONG_URL_THRESHOLD = 300
_PERCENT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_DOUBLE_ESCAPE_RE = re.compile(r"%25[0-9A-Fa-f]{2}")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return [token for token in _TOKEN_SPLIT_RE.split(text.lower()) if token]


def _safe_unquote(value: str, rounds: int = 2) -> str:
    result = value
    for _ in range(rounds):
        decoded = unquote(result, errors="replace")
        if decoded == result:
            break
        result = decoded
    return result


def _is_official_domain(hostname: str, brand: str) -> bool:
    for domain in BRAND_DOMAINS.get(brand, ()):
        if hostname == domain or hostname.endswith(f".{domain}"):
            return True
    return False


def _decode_idna_host(hostname: str) -> str:
    decoded_labels: list[str] = []
    for label in hostname.split("."):
        if label.startswith("xn--"):
            try:
                decoded_labels.append(label.encode("ascii").decode("idna"))
            except (UnicodeError, ValueError):
                decoded_labels.append(label)
        else:
            decoded_labels.append(label)
    return ".".join(decoded_labels)


def _character_script(char: str) -> str | None:
    if not char.isalpha():
        return None
    name = unicodedata.name(char, "")
    if not name:
        return None
    script = name.split(" ", 1)[0]
    if script in {"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC"}:
        return script
    return script  # Other scripts are reported but not all mixtures are flagged.


class URLHeuristicAnalyzer:
    """Runs all static heuristic checks against a parsed URL."""

    def __init__(self, parsed: ParsedURL) -> None:
        self.parsed = parsed

    def analyze(self) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._check_transport_security())
        findings.extend(self._check_ip_literal())
        findings.extend(self._check_userinfo())
        findings.extend(self._check_subdomains())
        findings.extend(self._check_shortener())
        findings.extend(self._check_idn_and_homographs())
        findings.extend(self._check_port())
        findings.extend(self._check_single_label_host())
        findings.extend(self._check_keywords())
        findings.extend(self._check_brand_impersonation())
        findings.extend(self._check_encoding())
        findings.extend(self._check_length())
        return findings

    def _check_transport_security(self) -> list[Finding]:
        if self.parsed.scheme != "http":
            return []
        if self.parsed.had_explicit_scheme:
            evidence = "The URL explicitly uses the unencrypted http:// scheme."
        else:
            evidence = (
                "No scheme was supplied; the URL was normalized using http:// "
                "because HTTPS was not specified."
            )
        return [
            Finding(
                id="missing_https",
                title="HTTPS is not used",
                category="transport_security",
                severity="medium",
                deduction=14,
                evidence=evidence,
                explanation=(
                    "Traffic sent over plain HTTP can be intercepted or modified in transit. "
                    "This is a transport weakness indicator, not proof that the site is malicious."
                ),
            )
        ]

    def _check_ip_literal(self) -> list[Finding]:
        if not self.parsed.is_ip:
            return []
        host = self.parsed.hostname
        if self.parsed.ip_version == 6:
            host = f"[{host}]"
        ip_class = self.parsed.ip_class  # new refined classification from validator
        # Map the ip_class to a user-friendly scope message and explanation
        scope_messages = {
            "private": " The address is in a private, local network range.",
            "loopback": " The address is the loopback address (127.0.0.1 / ::1).",
            "link_local": " The address is a link-local address (169.254.x.x).",
            "reserved": " The address is in a reserved/TEST-NET range.",
            "public": " The address is in a public routable range.",
        }
        scope = scope_messages.get(ip_class, " The address is in an unknown range.")
        ip_type_label = ip_class if ip_class else "public"
        return [
            Finding(
                id="ip_literal_host",
                title="Host is a literal IP address",
                category="host_structure",
                severity="high",
                deduction=28,
                evidence=f"The hostname is the IP address {host} rather than a named domain.{scope}",
                explanation=(
                    "Legitimate public services normally use recognizable domain names. "
                    "IP-address links hide the organization identity and are commonly used "
                    "in phishing, though they can also be legitimate for testing or internal systems. "
                    f"This appears to be a {ip_type_label} IP address."
                ),
            )
        ]

    def _check_userinfo(self) -> list[Finding]:
        if self.parsed.userinfo is None:
            return []
        return [
            Finding(
                id="userinfo_at_symbol",
                title="Misleading '@' userinfo component",
                category="url_structure",
                severity="high",
                deduction=20,
                evidence=(
                    "The URL authority contains an '@' symbol before the host, "
                    "which browsers interpret as userinfo credentials rather than part of the hostname."
                ),
                explanation=(
                    "Attackers often place a trusted-looking name before '@' so the link appears "
                    "to point at that name while the actual destination is the host after '@'."
                ),
            )
        ]

    def _check_subdomains(self) -> list[Finding]:
        if self.parsed.is_ip:
            return []
        labels = list(self.parsed.host_labels)
        if len(labels) <= 2:
            return []
        subdomain_labels = [label for label in labels[:-2] if label != "www"]
        count = len(subdomain_labels)
        if count < 3:
            return []
        severity = "high" if count >= 5 else "medium"
        deduction = 18 if count >= 5 else 10
        joined = ".".join(subdomain_labels)
        return [
            Finding(
                id="excessive_subdomains",
                title="Excessive number of subdomains",
                category="host_structure",
                severity=severity,
                deduction=deduction,
                evidence=f"The hostname contains {count} subdomain labels ({joined}).",
                explanation=(
                    "Long chains of subdomains are sometimes used to bury a deceptive keyword or "
                    "brand name and to make a URL look like a trusted hierarchy. Some legitimate "
                    "services also use many subdomains, so this is only a heuristic indicator."
                ),
            )
        ]

    def _check_shortener(self) -> list[Finding]:
        host = self.parsed.hostname
        matched = None
        for domain in SHORTENER_DOMAINS:
            if host == domain or host.endswith(f".{domain}"):
                matched = domain
                break
        if matched is None:
            return []
        return [
            Finding(
                id="url_shortener",
                title="URL uses a link-shortening service",
                category="redirection",
                severity="medium",
                deduction=15,
                evidence=f"The host '{host}' matches known URL shortener '{matched}'.",
                explanation=(
                    "Shortened links hide the final destination from the user. PHISHGUARD does not "
                    "follow or expand shortened links, so the real target is unknown. Shorteners "
                    "are not inherently malicious, but they are frequently used to disguise phishing links."
                ),
            )
        ]

    def _check_idn_and_homographs(self) -> list[Finding]:
        findings: list[Finding] = []
        unicode_host = self.parsed.unicode_hostname
        has_non_ascii = any(ord(char) > 127 for char in unicode_host)
        if has_non_ascii:
            findings.append(
                Finding(
                    id="internationalized_domain",
                    title="Internationalized (non-ASCII) domain name",
                    category="homograph",
                    severity="medium",
                    deduction=10,
                    evidence=f"The hostname contains non-ASCII characters: {unicode_host}",
                    explanation=(
                        "Internationalized domain names support non-Latin languages, but visually "
                        "similar characters can be used to imitate a trusted domain (homograph attack). "
                        "The normalized URL shows the punycode form."
                        ),
                    )
                )

        punycode_labels = [label for label in self.parsed.hostname.split(".") if label.startswith("xn--")]
        if punycode_labels:
            findings.append(
                Finding(
                    id="punycode_domain",
                    title="Punycode-encoded domain label detected",
                    category="homograph",
                    severity="high",
                    deduction=20,
                    evidence=f"The normalized hostname contains punycode label(s): {', '.join(punycode_labels)}.",
                    explanation=(
                        "Punycode labels (xn--) encode internationalized characters and can visually "
                        "resemble ordinary Latin domains. Inspect the decoded form carefully; punycode "
                        "itself is legitimate and not proof of malicious intent."
                        ),
                    )
                )

        inspect_host = unicode_host if has_non_ascii else _decode_idna_host(self.parsed.hostname)
        scripts = {
            _character_script(char)
            for char in inspect_host
        }
        scripts.discard(None)
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC"}:
            suspicious = sorted(scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC"})
            findings.append(
                Finding(
                    id="mixed_script_hostname",
                    title="Mixed-script hostname (homograph indicator)",
                    category="homograph",
                    severity="high",
                    deduction=25,
                    evidence=(
                        f"The hostname mixes Latin characters with {', '.join(suspicious).title()} "
                        f"characters: {inspect_host}"
                        ),
                    explanation=(
                        "Mixing Latin letters with visually similar characters from another script is "
                        "a common homograph technique used to imitate trusted domains. Legitimate "
                        "mixed-script domains are uncommon and should be verified independently."
                        ),
                    )
                )
        return findings

    def _check_port(self) -> list[Finding]:
        if not self.parsed.explicit_port or self.parsed.port is None:
            return []
        expected = 80 if self.parsed.scheme == "http" else 443
        if self.parsed.port == expected:
            return []
        return [
            Finding(
                id="unusual_port",
                title="Unusual network port",
                category="host_structure",
                severity="medium",
                deduction=10,
                evidence=(
                    f"The URL explicitly specifies port {self.parsed.port}, "
                    f"which is not the standard port {expected} for {self.parsed.scheme}."
                ),
                explanation=(
                    "Non-standard ports can indicate a service hosted outside normal web "
                    "infrastructure, but they are also used by legitimate development and internal services."
                ),
            )
        ]

    def _check_single_label_host(self) -> list[Finding]:
        if self.parsed.is_ip or len(self.parsed.host_labels) != 1:
            return []
        return [
            Finding(
                id="single_label_hostname",
                title="Single-label hostname without a domain suffix",
                category="host_structure",
                severity="low",
                deduction=8,
                evidence=f"The hostname '{self.parsed.hostname}' has no dot-separated domain suffix.",
                explanation=(
                    "Single-label hostnames usually refer to local network names or internal hosts. "
                    "They cannot identify a public organization and should not be treated as a public website."
                    ),
                )
            ]

    def _analysis_text(self, decoded: bool = True) -> str:
        raw = f"{self.parsed.hostname} {self.parsed.path} {self.parsed.query} {self.parsed.fragment}"
        return _safe_unquote(raw) if decoded else raw

    def _check_keywords(self) -> list[Finding]:
        text = self._analysis_text(decoded=True).lower()
        tokens = set(_tokenize(text))
        matched = sorted(tokens & SUSPICIOUS_KEYWORDS)
        if not matched:
            return []
        deduction = 15 if len(matched) >= 2 else 8
        return [
            Finding(
                id="suspicious_keywords",
                title="Account or credential-related keywords in URL",
                category="social_engineering",
                severity="medium",
                deduction=deduction,
                evidence=f"Found keyword(s) in the URL: {', '.join(matched)}.",
                explanation=(
                    "Phishing pages often include words such as login, verify, secure, or account "
                    "in the domain or path to appear legitimate or urgent. Such words are also common "
                    "on genuine websites, so this indicator alone is not proof of phishing."
                    ),
                )
            ]

    def _brand_tokens_in_host(self) -> dict[str, list[str]]:
        host_tokens = _tokenize(self.parsed.hostname)
        found: dict[str, list[str]] = {}
        for brand in BRAND_DOMAINS:
            if brand in host_tokens:
                found.setdefault(brand, []).append(brand)
                continue
            # Catch concatenated patterns such as "paypallogin" or "securepaypal".
            for token in host_tokens:
                if token == brand:
                    continue
                if token.startswith(brand):
                    remainder = token[len(brand) :]
                    if remainder in SUSPICIOUS_KEYWORDS:
                        found.setdefault(brand, []).append(token)
                        break
                if token.endswith(brand):
                    remainder = token[: -len(brand)]
                    if remainder in SUSPICIOUS_KEYWORDS:
                        found.setdefault(brand, []).append(token)
                        break
        return found

    def _check_brand_impersonation(self) -> list[Finding]:
        findings: list[Finding] = []
        host_brands = self._brand_tokens_in_host()
        host_suspected: dict[str, list[str]] = {}
        for brand, tokens in host_brands.items():
            if not _is_official_domain(self.parsed.hostname, brand):
                host_suspected[brand] = tokens
        if host_suspected:
            detail = ", ".join(
                f"{brand} (token: {', '.join(tokens)})" for brand, tokens in sorted(host_suspected.items())
            )
            findings.append(
                Finding(
                    id="brand_impersonation_host",
                    title="Brand name used outside its official domain",
                    category="brand_impersonation",
                    severity="high",
                    deduction=40,
                    evidence=(
                        f"Hostname '{self.parsed.hostname}' contains brand name(s) "
                        f"{', '.join(sorted(host_suspected))} but does not match known official "
                        f"domain(s) for that brand. Details: {detail}."
                        ),
                    explanation=(
                        "Placing a well-known brand name in a domain or subdomain that is not operated "
                        "by that brand is a common phishing pattern. The official-domain allowlist is "
                        "static and small; verify the organization through independent channels. "
                        "This finding is a heuristic indicator, not a confirmed impersonation."
                        ),
                    )
                )

        path_query_tokens = set(_tokenize(_safe_unquote(f"{self.parsed.path} {self.parsed.query}")))
        path_suspected = sorted(
            brand
            for brand in BRAND_DOMAINS
            if brand in path_query_tokens and not _is_official_domain(self.parsed.hostname, brand)
        )
        if path_suspected:
            findings.append(
                Finding(
                    id="brand_impersonation_path",
                    title="Brand name referenced in path on an unrelated domain",
                    category="brand_impersonation",
                    severity="medium",
                    deduction=12,
                    evidence=(
                        f"The path or query references brand name(s) {', '.join(path_suspected)} "
                        f"on host '{self.parsed.hostname}', which is not a known official domain for "
                        "that brand."
                        ),
                    explanation=(
                        "Phishing URLs sometimes include a trusted brand in the path (for example "
                        "'/paypal/login') so a casual glance looks legitimate. Some legitimate sites "
                        "also reference brands in articles or links, so verify the context."
                        ),
                    )
                )
        return findings

    def _check_encoding(self) -> list[Finding]:
        raw_path_query = f"{self.parsed.path}{'?' + self.parsed.query if self.parsed.query else ''}"
        if not raw_path_query:
            return []
        escape_count = len(_PERCENT_ESCAPE_RE.findall(raw_path_query))
        double_escape_count = len(_DOUBLE_ESCAPE_RE.findall(raw_path_query))
        high_ratio = escape_count >= 3 and escape_count * 3 >= len(raw_path_query)
        if double_escape_count == 0 and escape_count < 5 and not high_ratio:
            return []
        detail = f"{escape_count} percent-encoded byte sequence(s)"
        if double_escape_count:
            detail += f", including {double_escape_count} nested/double-encoded sequence(s)"
        return [
            Finding(
                id="excessive_encoding",
                title="Excessive or nested URL encoding",
                category="obfuscation",
                severity="medium",
                deduction=10,
                evidence=f"The path/query contains {detail}.",
                explanation=(
                    "Heavy or double percent-encoding can hide suspicious characters and parameters "
                    "from casual inspection. Normal URLs occasionally contain a few encoded "
                    "characters, so this is only a heuristic indicator."
                    ),
                )
            ]

    def _check_length(self) -> list[Finding]:
        length = len(self.parsed.original_url)
        if length <= 75:
            return []
        if length > _MAX_LONG_URL_THRESHOLD:
            deduction, severity, threshold = 20, "high", _MAX_LONG_URL_THRESHOLD
        elif length > 200:
            deduction, severity, threshold = 15, "medium", 200
        elif length > 120:
            deduction, severity, threshold = 10, "medium", 120
        else:
            deduction, severity, threshold = 5, "low", 75
        return [
            Finding(
                id="long_url",
                title="Unusually long URL",
                category="url_structure",
                severity=severity,
                deduction=deduction,
                evidence=f"The URL is {length} characters long (exceeds threshold of {threshold}).",
                explanation=(
                    "Very long URLs can be used to hide deceptive parameters or push the real "
                    "destination out of view in address bars and link previews. Legitimate URLs "
                    "can also be long, so length alone is not proof of phishing."
                    ),
                )
            ]