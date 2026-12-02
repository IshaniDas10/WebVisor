
from unittest.mock import MagicMock, patch

import pytest
import urllib3
from urllib3._collections import HTTPHeaderDict

from scanner.headers import scan_security_headers, SECURITY_HEADERS


PUBLIC_IP = "93.184.216.34"


def create_mock_response(status=200, headers=None):
    """Create a fake urllib3 HTTP response."""

    response = MagicMock()
    response.status = status
    response.headers = HTTPHeaderDict(headers or {})
    response.close = MagicMock()

    return response


def public_resolution(url):
    """Return a simulated successful public DNS resolution."""

    return (
        True,
        "URL is valid.",
        "example.com",
        443,
        [(2, PUBLIC_IP)]
    )


def test_scanner_blocks_invalid_url():

    with patch(
        "scanner.headers.resolve_public_addresses",
        return_value=(
            False,
            "Private or non-public IP addresses are blocked.",
            None,
            None,
            []
        )
    ), patch("scanner.headers._request_pinned") as mock_request:

        result = scan_security_headers("http://127.0.0.1")

    assert "error" in result
    mock_request.assert_not_called()


@patch("scanner.headers._request_pinned")
@patch("scanner.headers.resolve_public_addresses")
def test_scanner_detects_missing_security_headers(
    mock_resolve,
    mock_request
):

    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    response = create_mock_response()
    pool = MagicMock()

    mock_request.return_value = (response, pool)

    result = scan_security_headers("https://example.com")

    assert result["status_code"] == 200
    assert result["final_url"] == "https://example.com"

    for header in SECURITY_HEADERS:
        assert result["headers"][header]["status"] == "Missing"

    assert result["cookies"] == []

    mock_request.assert_called_once_with(
        "https://example.com",
        "example.com",
        443,
        PUBLIC_IP
    )

    response.close.assert_called_once()
    pool.close.assert_called_once()


@patch("scanner.headers._request_pinned")
@patch("scanner.headers.resolve_public_addresses")
def test_scanner_handles_connection_error(
    mock_resolve,
    mock_request
):

    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    mock_request.side_effect = urllib3.exceptions.HTTPError(
        "Connection failed"
    )

    result = scan_security_headers("https://example.com")

    assert result["error"] == (
        "Unable to connect to the target website."
    )


@patch("scanner.headers._request_pinned")
@patch("scanner.headers.resolve_public_addresses")
def test_scanner_blocks_unsafe_redirect(
    mock_resolve,
    mock_request
):

    mock_resolve.side_effect = [
        public_resolution("https://example.com"),
        (
            False,
            "Private or non-public IP addresses are blocked.",
            None,
            None,
            []
        )
    ]

    redirect_response = create_mock_response(
        status=302,
        headers={"Location": "http://127.0.0.1"}
    )

    pool = MagicMock()

    mock_request.return_value = (redirect_response, pool)

    result = scan_security_headers("https://example.com")

    assert "error" in result
    assert "Unsafe redirect blocked" in result["error"]

    mock_request.assert_called_once()
    redirect_response.close.assert_called_once()
    pool.close.assert_called_once()


@patch("scanner.headers._request_pinned")
@patch("scanner.headers.resolve_public_addresses")
def test_scanner_follows_safe_redirect(
    mock_resolve,
    mock_request
):

    mock_resolve.side_effect = [
        public_resolution("https://example.com"),
        public_resolution("https://example.com/home")
    ]

    redirect_response = create_mock_response(
        status=302,
        headers={"Location": "https://example.com/home"}
    )

    final_response = create_mock_response(status=200)

    redirect_pool = MagicMock()
    final_pool = MagicMock()

    mock_request.side_effect = [
        (redirect_response, redirect_pool),
        (final_response, final_pool)
    ]

    result = scan_security_headers("https://example.com")

    assert result["status_code"] == 200
    assert result["final_url"] == "https://example.com/home"

    assert mock_request.call_count == 2
    assert mock_resolve.call_count == 2

    redirect_response.close.assert_called_once()
    redirect_pool.close.assert_called_once()

    final_response.close.assert_called_once()
    final_pool.close.assert_called_once()

@patch("scanner.headers._request_pinned")
@patch("scanner.headers.resolve_public_addresses")
def test_scanner_follows_relative_redirect(
    mock_resolve,
    mock_request
):
    mock_resolve.side_effect = [
        public_resolution("https://example.com"),
        public_resolution("https://example.com/dashboard")
    ]

    redirect_response = create_mock_response(
        status=302,
        headers={"Location": "/dashboard"}
    )

    final_response = create_mock_response(status=200)

    mock_request.side_effect = [
        (redirect_response, MagicMock()),
        (final_response, MagicMock())
    ]

    result = scan_security_headers("https://example.com")

    assert result["status_code"] == 200
    assert result["final_url"] == "https://example.com/dashboard"

    assert mock_resolve.call_count == 2
    assert mock_request.call_count == 2


@patch("scanner.headers._request_pinned")
@patch("scanner.headers.resolve_public_addresses")
def test_scanner_stops_after_redirect_limit(
    mock_resolve,
    mock_request
):
    mock_resolve.side_effect = [
        public_resolution("https://example.com")
        for _ in range(6)
    ]

    responses_and_pools = []

    for number in range(6):
        response = create_mock_response(
            status=302,
            headers={"Location": f"/redirect-{number + 1}"}
        )

        pool = MagicMock()
        responses_and_pools.append((response, pool))

    mock_request.side_effect = responses_and_pools

    result = scan_security_headers("https://example.com")

    assert result["error"] == (
        "Too many redirects. Scan stopped."
    )

    assert mock_request.call_count == 6
    assert mock_resolve.call_count == 6

    for response, pool in responses_and_pools:
        response.close.assert_called_once()
        pool.close.assert_called_once()
