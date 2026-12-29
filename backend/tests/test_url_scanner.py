import socket

import pytest

from app.services.url_scanner import InvalidURLError, normalize_url, scan_url
from app.services.url_scanner.scoring import classify_risk


def finding_ids(findings):
    return {finding.id for finding in findings}


# ---------------------------------------------------------------------------
# Validation and normalization
# ---------------------------------------------------------------------------


def test_normalizes_scheme_host_default_port_and_path():
    parsed = normalize_url("  HTTP://Example.COM.:80  ")
    assert parsed.original_url == "HTTP://Example.COM.:80"
    assert parsed.normalized_url == "http://example.com/"
    assert parsed.hostname == "example.com"
    assert parsed.scheme == "http"
    assert parsed.had_explicit_scheme is True


def test_removes_https_default_port_and_preserves_path_query_fragment():
    parsed = normalize_url("HTTPS://EXAMPLE.com:443/Path/To?x=1&y=2#Section")
    assert parsed.normalized_url == "https://example.com/Path/To?x=1&y=2#Section"
    assert parsed.path == "/Path/To"
    assert parsed.query == "x=1&y=2"
    assert parsed.fragment == "Section"


def test_non_default_port_is_preserved():
    parsed = normalize_url("https://example.com:8443/path")
    assert parsed.port == 8443
    assert parsed.explicit_port is True
    assert parsed.normalized_url == "https://example.com:8443/path"


def test_schemeless_host_is_normalized_with_http_and_flagged():
    result = scan_url("example.com/login")
    assert result.parsed.normalized_url == "http://example.com/login"
    assert result.parsed.had_explicit_scheme is False
    assert "missing_https" in finding_ids(result.findings)


def test_schemeless_host_with_port_is_supported():
    parsed = normalize_url("example.com:8080/path")
    assert parsed.normalized_url == "http://example.com:8080/path"
    assert parsed.port == 8080


def test_idna_hostname_is_converted_to_punycode():
    parsed = normalize_url("https://bücher.example/")
    assert parsed.normalized_url == "https://xn--bcher-kva.example/"
    assert parsed.unicode_hostname == "bücher.example"


def test_ipv6_host_is_preserved_with_brackets():
    parsed = normalize_url("http://[2001:db8::1]:8080/test")
    assert parsed.normalized_url == "http://[2001:db8::1]:8080/test"
    assert parsed.is_ip is True
    assert parsed.ip_version == 6
    assert parsed.hostname == "2001:db8::1"


@pytest.mark.parametrize(
    ("url", "expected_code"),
    [
        ("", "empty_url"),
        ("   ", "empty_url"),
        ("https://exa mple.com", "whitespace"),
        ("https://example.com/\x00evil", "control_characters"),
        ("https://example.com\\@evil.com", "backslash"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("data:text/html,<script>alert(1)</script>", "unsupported_scheme"),
        ("ftp://example.com/file", "unsupported_scheme"),
        ("file:///etc/passwd", "unsupported_scheme"),
        ("mailto:user@example.com", "unsupported_scheme"),
        ("//example.com/path", "missing_scheme"),
        ("http:/example.com", "malformed_scheme"),
        ("http:example.com", "malformed_scheme"),
        ("https://", "missing_host"),
        ("http:///path", "missing_host"),
        ("https://example.com:abc/", "invalid_port"),
        ("https://example.com:99999/", "invalid_port"),
        ("https://example.com:0/", "invalid_port"),
        ("https://example.com:/", "invalid_port"),
        ("http://999.999.999.999/", "invalid_host"),
        ("http://%65xample.com/", "invalid_host"),
        ("http://-bad.example.com/", "invalid_host"),
        ("http://bad-.example.com/", "invalid_host"),
        ("http://bu_dget.example.com/", "invalid_host"),
        ("http://[::1", "malformed_url"),
        ("https://example.com/" + "a" * 2048, "url_too_long"),
    ],
)
def test_invalid_urls_are_rejected(url, expected_code):
    with pytest.raises(InvalidURLError) as exc_info:
        normalize_url(url)
    assert exc_info.value.code == expected_code
    assert exc_info.value.message


def test_non_string_input_is_rejected():
    with pytest.raises(InvalidURLError) as exc_info:
        normalize_url(123)  # type: ignore[arg-type]
    assert exc_info.value.code == "invalid_type"


# ---------------------------------------------------------------------------
# Safe URLs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://www.example.com/",
        "https://example.com/products?id=42",
        "https://www.google.com/search?q=weather",
        "https://www.paypal.com/signin",
        "https://accounts.google.com/signin",
        "https://github.com/openai/openai-python",
    ],
)
def test_ordinary_https_urls_score_safe(url):
    result = scan_url(url)
    assert result.safety_score >= 90
    assert result.risk_level == "safe"


def test_clean_url_has_no_findings_and_is_perfect_score():
    result = scan_url("https://www.example.com/")
    assert result.safety_score == 100
    assert result.total_deduction == 0
    assert result.findings == ()
    assert result.recommended_actions


def test_official_brand_domain_does_not_trigger_impersonation():
    result = scan_url("https://www.paypal.com/us/home")
    assert "brand_impersonation_host" not in finding_ids(result.findings)
    assert "brand_impersonation_path" not in finding_ids(result.findings)


# ---------------------------------------------------------------------------
# Individual heuristic indicators
# ---------------------------------------------------------------------------


def test_missing_https_indicator():
    result = scan_url("http://example.com/")
    assert finding_ids(result.findings) == {"missing_https"}
    assert result.safety_score == 86
    assert result.risk_level == "low"


def test_ip_literal_indicator():
    result = scan_url("https://203.0.113.10/login")
    assert "ip_literal_host" in finding_ids(result.findings)
    ip_finding = next(f for f in result.findings if f.id == "ip_literal_host")
    assert ip_finding.deduction == 28
    assert "203.0.113.10" in ip_finding.evidence


def test_private_ipv6_literal_indicator():
    result = scan_url("http://[::1]:8080/login")
    ids = finding_ids(result.findings)
    assert {"missing_https", "ip_literal_host", "unusual_port", "suspicious_keywords"} <= ids
    ip_finding = next(f for f in result.findings if f.id == "ip_literal_host")
    assert "loopback" in ip_finding.evidence


def test_userinfo_at_symbol_indicator_and_true_destination():
    result = scan_url("https://www.paypal.com@evil.example/login")
    assert result.parsed.hostname == "evil.example"
    assert "userinfo_at_symbol" in finding_ids(result.findings)
    assert "brand_impersonation_host" not in finding_ids(result.findings)
    assert result.risk_level in {"moderate", "high", "critical"}


def test_excessive_subdomains_indicator():
    moderate = scan_url("https://a.b.c.example.com/")
    assert "excessive_subdomains" in finding_ids(moderate.findings)
    moderate_finding = next(f for f in moderate.findings if f.id == "excessive_subdomains")
    assert moderate_finding.deduction == 10

    high = scan_url("https://a.b.c.d.e.example.com/")
    high_finding = next(f for f in high.findings if f.id == "excessive_subdomains")
    assert high_finding.deduction == 18
    assert high_finding.severity == "high"


def test_www_is_not_counted_as_an_excessive_subdomain():
    result = scan_url("https://www.login.example.com/")
    assert "excessive_subdomains" not in finding_ids(result.findings)


def test_url_shortener_indicator():
    result = scan_url("https://bit.ly/3abcXYZ")
    assert "url_shortener" in finding_ids(result.findings)
    assert result.safety_score == 85
    assert result.risk_level == "low"
    finding = next(f for f in result.findings if f.id == "url_shortener")
    assert "bit.ly" in finding.evidence


def test_punycode_and_homograph_indicators():
    result = scan_url("https://xn--pypal-4ve.com/")
    assert "punycode_domain" in finding_ids(result.findings)

    cyrillic_result = scan_url("https://ex\u0430mple.com/")
    ids = finding_ids(cyrillic_result.findings)
    assert {"internationalized_domain", "punycode_domain", "mixed_script_hostname"} <= ids
    assert cyrillic_result.parsed.normalized_url.startswith("https://xn--")


def test_legitimate_idn_without_mixed_scripts_is_not_mixed_script():
    result = scan_url("https://bücher.example/")
    ids = finding_ids(result.findings)
    assert "internationalized_domain" in ids
    assert "punycode_domain" in ids
    assert "mixed_script_hostname" not in ids


def test_unusual_port_indicator():
    result = scan_url("https://example.com:8443/")
    assert finding_ids(result.findings) == {"unusual_port"}
    assert result.safety_score == 90


def test_standard_port_is_not_flagged_and_is_normalized_away():
    result = scan_url("https://example.com:443/")
    assert result.findings == ()
    assert result.parsed.normalized_url == "https://example.com/"


def test_https_url_on_http_port_is_flagged_as_unusual():
    result = scan_url("https://example.com:80/")
    assert finding_ids(result.findings) == {"unusual_port"}


def test_single_label_hostname_indicator():
    result = scan_url("https://localhost/login")
    assert "single_label_hostname" in finding_ids(result.findings)


def test_suspicious_keywords_scoring():
    one = scan_url("https://example.com/login")
    one_finding = next(f for f in one.findings if f.id == "suspicious_keywords")
    assert one_finding.deduction == 8
    assert one.safety_score == 92

    two = scan_url("https://example.com/verify-account")
    two_finding = next(f for f in two.findings if f.id == "suspicious_keywords")
    assert two_finding.deduction == 15
    assert two.safety_score == 85


def test_keywords_are_detected_after_percent_decoding():
    result = scan_url("https://example.com/%6c%6f%67%69%6e")
    assert "suspicious_keywords" in finding_ids(result.findings)


def test_brand_impersonation_in_hostname():
    result = scan_url("https://paypal-login-secure.xyz/verify")
    ids = finding_ids(result.findings)
    assert "brand_impersonation_host" in ids
    assert "suspicious_keywords" in ids
    brand_finding = next(f for f in result.findings if f.id == "brand_impersonation_host")
    assert brand_finding.deduction == 40
    assert "paypal" in brand_finding.evidence
    assert result.risk_level in {"high", "critical"}


def test_brand_impersonation_concatenated_keyword_pattern():
    result = scan_url("https://paypallogin.com/")
    assert "brand_impersonation_host" in finding_ids(result.findings)


def test_brand_name_in_path_on_unrelated_domain():
    result = scan_url("https://example.com/paypal/login")
    ids = finding_ids(result.findings)
    assert "brand_impersonation_path" in ids
    assert "brand_impersonation_host" not in ids


def test_brand_as_subdomain_of_attacker_domain():
    result = scan_url("https://paypal.com.evil.example/")
    ids = finding_ids(result.findings)
    assert "brand_impersonation_host" in ids
    assert result.parsed.hostname == "paypal.com.evil.example"


def test_excessive_nested_encoding_indicator():
    result = scan_url("https://example.com/%2521%2522%2523%2524%2525")
    assert "excessive_encoding" in finding_ids(result.findings)


def test_ordinary_single_percent_encoding_is_not_flagged():
    result = scan_url("https://example.com/search?q=hello%20world")
    assert "excessive_encoding" not in finding_ids(result.findings)


@pytest.mark.parametrize(
    ("target_length", "expected_deduction"),
    [
        (80, 5),
        (130, 10),
        (210, 15),
        (310, 20),
    ],
)
def test_long_url_thresholds(target_length, expected_deduction):
    prefix = "https://example.com/"
    url = prefix + "a" * (target_length - len(prefix))
    assert len(url) == target_length
    result = scan_url(url)
    assert "long_url" in finding_ids(result.findings)
    finding = next(f for f in result.findings if f.id == "long_url")
    assert finding.deduction == expected_deduction


def test_seventy_five_character_url_is_not_flagged_as_long():
    prefix = "https://example.com/"
    url = prefix + "a" * (75 - len(prefix))
    result = scan_url(url)
    assert "long_url" not in finding_ids(result.findings)


# ---------------------------------------------------------------------------
# Scoring, report invariants, and security guarantees
# ---------------------------------------------------------------------------


def test_score_and_report_invariants_for_many_urls():
    urls = [
        "https://www.example.com/",
        "http://192.168.1.10:8080/login/verify-account",
        "https://paypal-login-secure.xyz/verify",
        "https://bit.ly/abc",
        "https://user:pass@example.com:8443/path",
        "https://a.b.c.d.e.example.com/" + "x" * 150,
        "https://xn--exmple-4nf.com/",
    ]
    for url in urls:
        result = scan_url(url)
        assert 0 <= result.safety_score <= 100
        assert result.total_deduction == sum(f.deduction for f in result.findings)
        assert result.safety_score == max(0, 100 - result.total_deduction)
        assert result.risk_level == classify_risk(result.safety_score)
        assert result.recommended_actions
        assert len({f.id for f in result.findings}) == len(result.findings)
        for finding in result.findings:
            assert finding.deduction > 0
            assert finding.severity in {"low", "medium", "high", "critical"}
            assert finding.assessment_type == "heuristic_indicator"
            assert finding.evidence
            assert finding.explanation
            assert finding.title


def test_score_never_goes_below_zero():
    # Deliberately combines many indicators so raw deductions exceed 100.
    url = (
        "http://user:pass@paypal-login-secure.verify.a.b.c.d.e.example.com:8080/"
        "login/verify/account/%2521%2522%2523%2524%2525/" + "x" * 300
    )
    result = scan_url(url)
    assert result.safety_score == 0
    assert result.total_deduction > 100
    assert result.risk_level == "critical"


def test_risk_classification_boundaries():
    assert classify_risk(100) == "safe"
    assert classify_risk(90) == "safe"
    assert classify_risk(89) == "low"
    assert classify_risk(75) == "low"
    assert classify_risk(74) == "moderate"
    assert classify_risk(55) == "moderate"
    assert classify_risk(54) == "high"
    assert classify_risk(30) == "high"
    assert classify_risk(29) == "critical"
    assert classify_risk(0) == "critical"


def test_scan_performs_no_network_access(monkeypatch):
    def guarded_connect(*args, **kwargs):
        raise AssertionError("URL scanner must not open network connections")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "create_connection", guarded_connect)

    result = scan_url("https://paypal-login-secure.xyz/verify")
    assert result.safety_score < 100


# ---------------------------------------------------------------------------
# Focused Security & Accuracy Audit Tests (IP Types, Ports, Impersonation)
# ---------------------------------------------------------------------------


def test_ip_address_classification_granular_types():
    # Private IP
    res_private = scan_url("https://192.168.1.1/admin")
    ip_find_priv = next(f for f in res_private.findings if f.id == "ip_literal_host")
    assert "private IP address" in ip_find_priv.explanation
    assert ip_find_priv.assessment_type == "heuristic_indicator"

    # Loopback IP
    res_loopback = scan_url("https://127.0.0.1:8080/")
    ip_find_loop = next(f for f in res_loopback.findings if f.id == "ip_literal_host")
    assert "loopback IP address" in ip_find_loop.explanation

    # Link-local IP
    res_link = scan_url("https://169.254.10.20/")
    ip_find_link = next(f for f in res_link.findings if f.id == "ip_literal_host")
    assert "link_local IP address" in ip_find_link.explanation

    # Reserved TEST-NET IP
    res_res = scan_url("https://192.0.2.1/")
    ip_find_res = next(f for f in res_res.findings if f.id == "ip_literal_host")
    assert "reserved IP address" in ip_find_res.explanation

    # Public IP
    res_pub = scan_url("https://8.8.8.8/")
    ip_find_pub = next(f for f in res_pub.findings if f.id == "ip_literal_host")
    assert "public IP address" in ip_find_pub.explanation


def test_http_transport_weakness_framing():
    result = scan_url("http://example.com/")
    finding = next(f for f in result.findings if f.id == "missing_https")
    assert finding.category == "transport_security"
    assert "transport weakness indicator, not proof" in finding.explanation
    assert finding.severity == "medium"


def test_unusual_port_contextual_risk():
    result = scan_url("https://example.com:8443/")
    finding = next(f for f in result.findings if f.id == "unusual_port")
    assert "legitimate development and internal services" in finding.explanation


def test_brand_impersonation_allowlist_vs_suspicious_patterns():
    # Official domain: no impersonation finding
    official = scan_url("https://accounts.google.com/login")
    assert not any(f.category == "brand_impersonation" for f in official.findings)

    # Subdomain impersonation on attacker domain
    impersonated = scan_url("https://paypal.com.attacker.com/login")
    host_finding = next(f for f in impersonated.findings if f.id == "brand_impersonation_host")
    assert "paypal" in host_finding.evidence
    assert host_finding.assessment_type == "heuristic_indicator"

    # Brand in path on unrelated domain
    path_impersonated = scan_url("https://unrelated-domain.com/paypal/signin")
    path_finding = next(f for f in path_impersonated.findings if f.id == "brand_impersonation_path")
    assert "paypal" in path_finding.evidence


def test_duplicate_indicator_prevention_and_bounds():
    # Requesting the same URL with multiple redundant indicators ensures no duplicated finding IDs
    result = scan_url("http://paypal-login.paypal-secure.com/paypal/login")
    finding_ids_set = set(f.id for f in result.findings)
    assert len(finding_ids_set) == len(result.findings)  # no duplicate IDs
    assert 0 <= result.safety_score <= 100

