
from unittest.mock import MagicMock, patch

import pytest
import requests

from scanner.headers import scan_security_headers, SECURITY_HEADERS


def create_mock_response(status_code=200, headers=None):
    """Create a fake HTTP response for scanner tests."""
    response = MagicMock()

    response.status_code = status_code
    response.headers = headers or {}

    response.raw.headers.getlist.return_value = []

    return response


def test_scanner_blocks_invalid_url():
    with patch("scanner.headers.requests.get") as mock_get:
        result = scan_security_headers("http://127.0.0.1")

    assert "error" in result
    mock_get.assert_not_called()


@patch("scanner.headers.requests.get")
def test_scanner_detects_missing_security_headers(mock_get):
    response = create_mock_response()
    mock_get.return_value = response

    result = scan_security_headers("https://example.com")

    assert result["status_code"] == 200
    assert result["final_url"] == "https://example.com"

    for header in SECURITY_HEADERS:
        assert result["headers"][header]["status"] == "Missing"

    assert result["cookies"] == []
    response.close.assert_called_once()


@patch("scanner.headers.requests.get")
def test_scanner_handles_connection_error(mock_get):
    mock_get.side_effect = requests.RequestException(
        "Connection failed"
    )

    result = scan_security_headers("https://example.com")

    assert "error" in result
    assert result["error"] == (
        "Unable to connect to the target website."
    )


@patch("scanner.headers.requests.get")
def test_scanner_blocks_unsafe_redirect(mock_get):
    response = create_mock_response(
        status_code=302,
        headers={"Location": "http://127.0.0.1"}
    )

    mock_get.return_value = response

    result = scan_security_headers("https://example.com")

    assert "error" in result
    assert "Unsafe redirect blocked" in result["error"]

    mock_get.assert_called_once()
    response.close.assert_called_once()


@patch("scanner.headers.requests.get")
def test_scanner_follows_safe_redirect(mock_get):
    redirect_response = create_mock_response(
        status_code=302,
        headers={"Location": "https://example.com/home"}
    )

    final_response = create_mock_response(status_code=200)

    mock_get.side_effect = [
        redirect_response,
        final_response
    ]

    result = scan_security_headers("https://example.com")

    assert result["status_code"] == 200
    assert result["final_url"] == "https://example.com/home"

    assert mock_get.call_count == 2
    redirect_response.close.assert_called_once()
    final_response.close.assert_called_once()
