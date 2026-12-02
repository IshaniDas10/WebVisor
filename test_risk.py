
import pytest

from scanner.risk_analyzer import calculate_security_score


def test_empty_scan_results():
    result = calculate_security_score({})

    assert result["score"] == 100
    assert result["rating"] == "Excellent"
    assert result["total_findings"] == 0


def test_missing_high_severity_headers():
    scan_results = {
        "headers": {
            "Content-Security-Policy": {
                "status": "Missing",
                "recommendation": "Configure CSP."
            },
            "Strict-Transport-Security": {
                "status": "Missing",
                "recommendation": "Configure HSTS."
            }
        }
    }

    result = calculate_security_score(scan_results)

    assert result["score"] == 70
    assert result["severity_counts"]["High"] == 2
    assert result["total_findings"] == 2


def test_review_header_gets_medium_severity():
    scan_results = {
        "headers": {
            "X-Frame-Options": {
                "status": "Review",
                "recommendation": "Review configuration."
            }
        }
    }

    result = calculate_security_score(scan_results)

    assert result["score"] == 92
    assert result["severity_counts"]["Medium"] == 1


def test_cookie_security_deductions():
    scan_results = {
        "cookies": [
            {
                "name": "session_id",
                "issues": [
                    "HttpOnly flag is missing.",
                    "SameSite attribute is missing."
                ]
            }
        ]
    }

    result = calculate_security_score(scan_results)

    assert result["score"] == 89
    assert result["severity_counts"]["Medium"] == 1
    assert result["severity_counts"]["Low"] == 1


@pytest.mark.parametrize(
    "ssl_status",
    ["Not Secure", "Invalid", "Expired"],
)
def test_invalid_ssl_status_creates_high_finding(ssl_status):
    scan_results = {
        "ssl": {
            "status": ssl_status
        }
    }

    result = calculate_security_score(scan_results)

    assert result["score"] == 85
    assert result["severity_counts"]["High"] == 1


def test_security_score_never_goes_below_zero():
    scan_results = {
        "headers": {
            f"Header-{index}": {
                "status": "Review",
                "recommendation": "Review configuration."
            }
            for index in range(20)
        }
    }

    result = calculate_security_score(scan_results)

    assert result["score"] == 0
    assert result["rating"] == "Poor"


@pytest.mark.parametrize(
    "headers, expected_rating",
    [
        (
            {"Content-Security-Policy": {"status": "Missing"}},
            "Good"
        ),
        (
            {
                "Content-Security-Policy": {"status": "Missing"},
                "X-Frame-Options": {"status": "Review"},
            },
            "Good"
        ),
        (
            {
                "Content-Security-Policy": {"status": "Missing"},
                "X-Frame-Options": {"status": "Review"},
                "Referrer-Policy": {"status": "Review"},
            },
            "Needs Improvement"
        ),
        (
            {
                "Content-Security-Policy": {"status": "Missing"},
                "Strict-Transport-Security": {"status": "Missing"},
                "X-Frame-Options": {"status": "Review"},
                "Referrer-Policy": {"status": "Review"},
            },
            "Needs Improvement"
        ),
        (
            {
                "Content-Security-Policy": {"status": "Missing"},
                "Strict-Transport-Security": {"status": "Missing"},
                "X-Frame-Options": {"status": "Review"},
                "Referrer-Policy": {"status": "Review"},
                "Permissions-Policy": {"status": "Review"},
            },
            "Poor"
        ),
    ],
)
def test_security_rating(headers, expected_rating):
    result = calculate_security_score({"headers": headers})

    assert result["rating"] == expected_rating

def test_score_boundary_at_90():
    headers = {
        "X-Frame-Options": {
            "status": "Review"
        }
    }

    result = calculate_security_score({"headers": headers})

    assert result["score"] == 92
    assert result["rating"] == "Excellent"


def test_score_boundary_at_75():
    headers = {
        "Content-Security-Policy": {"status": "Missing"},
        "X-Frame-Options": {"status": "Review"}
    }

    result = calculate_security_score({"headers": headers})

    assert result["score"] == 77
    assert result["rating"] == "Good"


def test_unknown_header_status_does_not_create_finding():
    scan_results = {
        "headers": {
            "X-Frame-Options": {
                "status": "Configured"
            }
        }
    }

    result = calculate_security_score(scan_results)

    assert result["score"] == 100
    assert result["total_findings"] == 0


def test_missing_optional_scan_sections():
    result = calculate_security_score({
        "headers": {},
        "cookies": []
    })

    assert result["score"] == 100
    assert result["total_findings"] == 0


def test_all_severity_counts_are_returned():
    result = calculate_security_score({})

    assert result["severity_counts"] == {
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

@pytest.mark.parametrize(
    "scan_results",
    [
        {"headers": None},
        {"cookies": None},
        {"ssl": None},
    ],
)
def test_invalid_scan_section_types_raise_value_error(scan_results):
    with pytest.raises(ValueError):
        calculate_security_score(scan_results)


def test_non_dictionary_scan_results_raise_value_error():
    with pytest.raises(ValueError):
        calculate_security_score(None)


def test_invalid_header_details_raise_value_error():
    with pytest.raises(ValueError):
        calculate_security_score({
            "headers": {
                "Content-Security-Policy": None
            }
        })
