import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_scan_url_safe_report():
    response = client.post("/api/v1/scan/url", json={"url": "https://www.example.com/"})
    assert response.status_code == 200
    body = response.json()

    assert body["scan_type"] == "url"
    assert body["original_url"] == "https://www.example.com/"
    assert body["normalized_url"] == "https://www.example.com/"
    assert body["safety_score"] == 100
    assert body["risk_level"] == "safe"
    assert body["total_deduction"] == 0
    assert body["assessment_type"] == "static_heuristic_analysis"
    assert body["confirmed_threat"] is False
    assert body["findings"] == []
    assert body["recommended_actions"]
    assert "did not visit the URL" in body["disclaimer"]


def test_scan_url_suspicious_report_has_explainable_findings():
    response = client.post(
        "/api/v1/scan/url",
        json={"url": "http://192.168.1.10:8080/login/verify-account"},
    )
    assert response.status_code == 200
    body = response.json()

    assert body["safety_score"] < 100
    assert body["risk_level"] in {"moderate", "high", "critical"}
    assert body["total_deduction"] == sum(f["deduction"] for f in body["findings"])
    assert body["safety_score"] == max(0, 100 - body["total_deduction"])
    assert body["confirmed_threat"] is False

    finding_ids = {f["id"] for f in body["findings"]}
    assert {"missing_https", "ip_literal_host", "unusual_port", "suspicious_keywords"} <= finding_ids

    for finding in body["findings"]:
        assert finding["assessment_type"] == "heuristic_indicator"
        assert finding["deduction"] > 0
        assert finding["evidence"]
        assert finding["explanation"]
        assert finding["title"]
        assert finding["category"]
        assert finding["severity"] in {"low", "medium", "high", "critical"}


def test_scan_url_includes_brand_and_homograph_indicators():
    brand_response = client.post(
        "/api/v1/scan/url", json={"url": "https://paypal-secure-login.xyz/verify"}
    )
    assert brand_response.status_code == 200
    brand_body = brand_response.json()
    assert any(f["id"] == "brand_impersonation_host" for f in brand_body["findings"])
    assert brand_body["risk_level"] in {"high", "critical"}

    homograph_response = client.post("/api/v1/scan/url", json={"url": "https://ex\u0430mple.com/"})
    assert homograph_response.status_code == 200
    homograph_body = homograph_response.json()
    homograph_ids = {f["id"] for f in homograph_body["findings"]}
    assert {"internationalized_domain", "punycode_domain", "mixed_script_hostname"} <= homograph_ids
    assert homograph_body["normalized_url"].startswith("https://xn--")


@pytest.mark.parametrize(
    ("url", "expected_code"),
    [
        ("", "empty_url"),
        ("   ", "empty_url"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("ftp://example.com", "unsupported_scheme"),
        ("https://exa mple.com", "whitespace"),
        ("https://", "missing_host"),
        ("https://example.com:99999/", "invalid_port"),
        ("http://999.999.999.999/", "invalid_host"),
        ("https://example.com/" + "a" * 2048, "url_too_long"),
    ],
)
def test_scan_url_rejects_malformed_input_with_422(url, expected_code):
    response = client.post("/api/v1/scan/url", json={"url": url})
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["code"] == expected_code
    assert detail["message"]


def test_scan_url_missing_field_returns_422():
    response = client.post("/api/v1/scan/url", json={})
    assert response.status_code == 422


def test_scan_url_route_is_documented_in_openapi():
    schema = app.openapi()
    assert "/api/v1/scan/url" in schema["paths"]
    assert "post" in schema["paths"]["/api/v1/scan/url"]
