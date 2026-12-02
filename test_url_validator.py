
import socket
import pytest

from unittest.mock import patch

from scanner.url_validator import validate_url


# Helper: create a realistic socket.getaddrinfo() result
def make_dns_result(ip):
    return (
        socket.AF_INET,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (ip, 443)
    )


# Basic URL validation tests
@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://example.com", True),
        ("http://example.com", True),
        ("https://example.com:443", True),
        ("http://example.com:80", True),

        ("ftp://example.com", False),
        ("https://example.com:8080", False),
        ("http://example.com:443", False),
        ("https://example.com:80", False),

        ("http://localhost:5000", False),
        ("http://127.0.0.1", False),
        ("http://192.168.1.1", False),
        ("http://[::1]", False),

        ("https://user:password@example.com", False),
        ("https://@example.com", False),

        ("", False),
        ("not-a-url", False),
        (" https://example.com", False),
    ],
)
def test_validate_url(url, expected):
    is_valid, message = validate_url(url)

    assert is_valid == expected, (
        f"Unexpected result for {url}: {message}"
    )


# Non-string input tests
@pytest.mark.parametrize(
    "url",
    [
        None,
        123,
        [],
    ],
)
def test_validate_url_rejects_non_string_input(url):
    is_valid, message = validate_url(url)

    assert is_valid is False


# DNS resolution tests
@patch("scanner.url_validator.socket.getaddrinfo")
def test_public_ip_is_allowed(mock_dns):
    mock_dns.return_value = [
        make_dns_result("93.184.216.34")
    ]

    is_valid, message = validate_url("https://example.com")

    assert is_valid is True


@patch("scanner.url_validator.socket.getaddrinfo")
def test_private_ip_is_blocked(mock_dns):
    mock_dns.return_value = [
        make_dns_result("192.168.1.10")
    ]

    is_valid, message = validate_url("https://example.com")

    assert is_valid is False


@patch("scanner.url_validator.socket.getaddrinfo")
def test_mixed_public_and_private_ips_are_blocked(mock_dns):
    mock_dns.return_value = [
        make_dns_result("93.184.216.34"),
        make_dns_result("10.0.0.5"),
    ]

    is_valid, message = validate_url("https://example.com")

    assert is_valid is False


@patch("scanner.url_validator.socket.getaddrinfo")
def test_empty_dns_result_is_blocked(mock_dns):
    mock_dns.return_value = []

    is_valid, message = validate_url("https://example.com")

    assert is_valid is False


@patch("scanner.url_validator.socket.getaddrinfo")
def test_dns_failure_is_handled(mock_dns):
    mock_dns.side_effect = socket.gaierror

    is_valid, message = validate_url("https://example.com")

    assert is_valid is False
