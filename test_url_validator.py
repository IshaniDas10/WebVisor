
import socket
import pytest

from unittest.mock import patch

from scanner.url_validator import (
    validate_url,
    resolve_public_addresses,
)


# Helper: create realistic DNS results for IPv4 and IPv6
def make_dns_result(ip):
    parsed_ip = __import__("ipaddress").ip_address(ip)

    if parsed_ip.version == 6:
        return (
            socket.AF_INET6,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            (ip, 443, 0, 0),
        )

    return (
        socket.AF_INET,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (ip, 443),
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


# Local and internal hostname tests
@pytest.mark.parametrize(
    "hostname",
    [
        "localhost",
        "test.localhost",
        "printer.local",
        "server.internal",
    ],
)
def test_local_and_internal_hostnames_are_blocked(hostname):
    is_valid, message = validate_url(
        f"https://{hostname}"
    )

    assert is_valid is False


# Non-global IPv4 address tests
@pytest.mark.parametrize(
    "ip",
    [
        "100.64.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "240.0.0.1",
    ],
)
@patch("scanner.url_validator.socket.getaddrinfo")
def test_non_global_ipv4_addresses_are_blocked(mock_dns, ip):
    mock_dns.return_value = [make_dns_result(ip)]

    is_valid, message = validate_url("https://example.com")

    assert is_valid is False


# IPv6 address tests
@patch("scanner.url_validator.socket.getaddrinfo")
def test_public_ipv6_address_is_allowed(mock_dns):
    mock_dns.return_value = [
        make_dns_result("2606:4700:4700::1111")
    ]

    is_valid, message = validate_url("https://example.com")

    assert is_valid is True


@patch("scanner.url_validator.socket.getaddrinfo")
def test_private_ipv6_address_is_blocked(mock_dns):
    mock_dns.return_value = [
        make_dns_result("fd00::1")
    ]

    is_valid, message = validate_url("https://example.com")

    assert is_valid is False


# Hostname normalization tests
@patch("scanner.url_validator.socket.getaddrinfo")
def test_trailing_dot_hostname_is_normalized(mock_dns):
    mock_dns.return_value = [
        make_dns_result("93.184.216.34")
    ]

    result = resolve_public_addresses(
        "https://example.com."
    )

    is_valid, message, hostname, port, addresses = result

    assert is_valid is True
    assert hostname == "example.com"
    assert port == 443
    mock_dns.assert_called_once_with(
        "example.com",
        443,
        type=socket.SOCK_STREAM,
    )


# Invalid port tests
@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:99999",
        "https://example.com:abc",
        "http://example.com:65536",
    ],
)
def test_invalid_ports_are_blocked(url):
    is_valid, message = validate_url(url)

    assert is_valid is False


# URL character validation
@pytest.mark.parametrize(
    "url",
    [
        "https://example.com\n",
        "https://example.com\t",
        "https://example.com\x00",
        "https://example.com\x7f",
    ],
)
def test_control_characters_are_blocked(url):
    is_valid, message = validate_url(url)

    assert is_valid is False


# Detailed resolver output tests
@patch("scanner.url_validator.socket.getaddrinfo")
def test_resolver_returns_validated_connection_details(mock_dns):
    mock_dns.return_value = [
        make_dns_result("93.184.216.34")
    ]

    is_valid, message, hostname, port, addresses = (
        resolve_public_addresses("https://example.com")
    )

    assert is_valid is True
    assert hostname == "example.com"
    assert port == 443
    assert addresses == [
        (socket.AF_INET, "93.184.216.34")
    ]


@patch("scanner.url_validator.socket.getaddrinfo")
def test_duplicate_dns_addresses_are_removed(mock_dns):
    result = make_dns_result("93.184.216.34")
    mock_dns.return_value = [result, result]

    is_valid, message, hostname, port, addresses = (
        resolve_public_addresses("https://example.com")
    )

    assert is_valid is True
    assert len(addresses) == 1


@patch("scanner.url_validator.socket.getaddrinfo")
def test_general_dns_os_error_is_handled(mock_dns):
    mock_dns.side_effect = OSError("DNS unavailable")

    is_valid, message = validate_url("https://example.com")

    assert is_valid is False
