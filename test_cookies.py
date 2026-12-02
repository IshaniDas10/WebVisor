
import pytest

from scanner.cookie_checker import analyze_cookies


def test_fully_secured_cookie():
    headers = [
        "session=abc123; Secure; HttpOnly; SameSite=Strict"
    ]

    result = analyze_cookies(headers)

    assert len(result) == 1
    assert result[0]["name"] == "session"
    assert result[0]["status"] == "Configured"
    assert result[0]["secure"] is True
    assert result[0]["httponly"] is True
    assert result[0]["samesite"] == "Strict"
    assert result[0]["issues"] == []


def test_cookie_missing_security_attributes():
    headers = ["session=abc123"]

    result = analyze_cookies(headers)

    assert result[0]["status"] == "Review"
    assert "Secure flag is missing." in result[0]["issues"]
    assert "HttpOnly flag is missing." in result[0]["issues"]
    assert "SameSite attribute is missing." in result[0]["issues"]


def test_samesite_none_without_secure():
    headers = ["session=abc123; SameSite=None"]

    result = analyze_cookies(headers)

    assert result[0]["status"] == "Review"
    assert "SameSite=None requires the Secure flag." in result[0]["issues"]


@pytest.mark.parametrize(
    "same_site",
    ["Strict", "Lax", "None"],
)
def test_valid_samesite_values(same_site):
    headers = [
        f"session=abc123; Secure; HttpOnly; SameSite={same_site}"
    ]

    result = analyze_cookies(headers)

    assert result[0]["samesite"] == same_site
    assert result[0]["status"] == "Configured"


def test_invalid_samesite_value():
    headers = [
        "session=abc123; Secure; HttpOnly; SameSite=Invalid"
    ]

    result = analyze_cookies(headers)

    assert result[0]["status"] == "Review"
    assert "SameSite attribute has an invalid value." in result[0]["issues"]


def test_empty_cookie_headers():
    result = analyze_cookies([])

    assert result == []


def test_cookie_domain_and_path():
    headers = [
        "session=abc123; Secure; HttpOnly; SameSite=Lax; Domain=example.com; Path=/account"
    ]

    result = analyze_cookies(headers)

    assert result[0]["domain"] == "example.com"
    assert result[0]["path"] == "/account"

def test_cookie_attributes_are_case_insensitive():
    headers = [
        "session=abc123; secure; httponly; samesite=strict"
    ]

    result = analyze_cookies(headers)

    assert len(result) == 1
    assert result[0]["status"] == "Configured"
    assert result[0]["secure"] is True
    assert result[0]["httponly"] is True
    assert result[0]["samesite"].lower() == "strict"


def test_multiple_cookie_headers():
    headers = [
        "session=abc; Secure; HttpOnly; SameSite=Strict",
        "theme=dark; Secure; SameSite=Lax"
    ]

    result = analyze_cookies(headers)

    assert len(result) == 2
    assert result[0]["name"] == "session"
    assert result[1]["name"] == "theme"


def test_malformed_cookie_header():
    headers = ["=invalid-cookie"]

    result = analyze_cookies(headers)

    assert result == []


def test_cookie_with_empty_value():
    headers = [
        "session=; Secure; HttpOnly; SameSite=Strict"
    ]

    result = analyze_cookies(headers)

    assert len(result) == 1
    assert result[0]["name"] == "session"
    assert result[0]["status"] == "Configured"


def test_samesite_none_with_secure():
    headers = [
        "session=abc123; Secure; HttpOnly; SameSite=None"
    ]

    result = analyze_cookies(headers)

    assert result[0]["status"] == "Configured"
    assert result[0]["samesite"] == "None"
    assert result[0]["issues"] == []
