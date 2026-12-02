
from unittest.mock import patch

from scanner.scan_engine import run_full_scan


def create_mock_scan_results():
    return {
        "final_url": "https://example.com",
        "status_code": 200,
        "headers": {
            "Content-Security-Policy": {
                "status": "Missing"
            },
            "Strict-Transport-Security": {
                "status": "Missing"
            }
        },
        "cookies": [
            {
                "name": "session",
                "status": "Secure"
            }
        ]
    }


def create_mock_ssl_results():
    return {
        "status": "Valid",
        "hostname": "example.com",
        "expiry_date": "2027-12-01T00:00:00+00:00",
        "days_remaining": 365,
        "message": "TLS certificate verified successfully."
    }


def create_mock_risk_results():
    return {
        "score": 70,
        "rating": "Needs Improvement",
        "total_findings": 2,
        "findings": [
            {
                "issue": "Missing CSP",
                "severity": "High",
                "recommendation": "Configure Content-Security-Policy."
            },
            {
                "issue": "Missing HSTS",
                "severity": "High",
                "recommendation": "Enable HTTP Strict Transport Security."
            }
        ]
    }


@patch("scanner.scan_engine.calculate_security_score")
@patch("scanner.scan_engine.check_ssl")
@patch("scanner.scan_engine.scan_security_headers")
def test_full_scan_success(
    mock_headers,
    mock_ssl,
    mock_risk
):
    mock_headers.return_value = create_mock_scan_results()
    mock_ssl.return_value = create_mock_ssl_results()
    mock_risk.return_value = create_mock_risk_results()

    report = run_full_scan("https://example.com")

    assert report["target"] == "https://example.com"
    assert report["status_code"] == 200

    assert "headers" in report
    assert "cookies" in report
    assert "ssl" in report
    assert "risk" in report

    assert report["ssl"]["status"] == "Valid"
    assert report["risk"]["score"] == 70
    assert report["risk"]["total_findings"] == 2

    mock_headers.assert_called_once_with("https://example.com")
    mock_ssl.assert_called_once_with("https://example.com")
    mock_risk.assert_called_once()


@patch("scanner.scan_engine.calculate_security_score")
@patch("scanner.scan_engine.check_ssl")
@patch("scanner.scan_engine.scan_security_headers")
def test_full_scan_stops_when_http_scan_fails(
    mock_headers,
    mock_ssl,
    mock_risk
):
    mock_headers.return_value = {
        "error": "Unable to connect to the target website."
    }

    report = run_full_scan("https://example.com")

    assert "error" in report
    assert report["error"] == (
        "Unable to connect to the target website."
    )

    mock_ssl.assert_not_called()
    mock_risk.assert_not_called()


@patch("scanner.scan_engine.calculate_security_score")
@patch("scanner.scan_engine.check_ssl")
@patch("scanner.scan_engine.scan_security_headers")
def test_full_scan_uses_final_redirected_url(
    mock_headers,
    mock_ssl,
    mock_risk
):
    scan_results = create_mock_scan_results()
    scan_results["final_url"] = "https://example.com/home"

    mock_headers.return_value = scan_results
    mock_ssl.return_value = create_mock_ssl_results()
    mock_risk.return_value = create_mock_risk_results()

    report = run_full_scan("https://example.com")

    assert report["target"] == "https://example.com/home"
    mock_ssl.assert_called_once_with("https://example.com/home")


@patch("scanner.scan_engine.calculate_security_score")
@patch("scanner.scan_engine.check_ssl")
@patch("scanner.scan_engine.scan_security_headers")
def test_full_scan_includes_cookies_and_findings(
    mock_headers,
    mock_ssl,
    mock_risk
):
    mock_headers.return_value = create_mock_scan_results()
    mock_ssl.return_value = create_mock_ssl_results()
    mock_risk.return_value = create_mock_risk_results()

    report = run_full_scan("https://example.com")

    assert len(report["cookies"]) == 1
    assert report["cookies"][0]["name"] == "session"

    assert len(report["risk"]["findings"]) == 2
    assert report["risk"]["findings"][0]["severity"] == "High"


@patch("scanner.scan_engine.calculate_security_score")
@patch("scanner.scan_engine.check_ssl")
@patch("scanner.scan_engine.scan_security_headers")
def test_full_scan_handles_empty_cookies(
    mock_headers,
    mock_ssl,
    mock_risk
):
    scan_results = create_mock_scan_results()
    scan_results["cookies"] = []

    mock_headers.return_value = scan_results
    mock_ssl.return_value = create_mock_ssl_results()
    mock_risk.return_value = create_mock_risk_results()

    report = run_full_scan("https://example.com")

    assert report["cookies"] == []
