
import ssl
import socket

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from scanner.ssl_checker import check_ssl


PUBLIC_IP = "93.184.216.34"


def public_resolution(url):

    return (
        True,
        "URL is valid.",
        "example.com",
        443,
        [(socket.AF_INET, PUBLIC_IP)]
    )


def setup_mock_tls():

    mock_context = MagicMock()
    mock_socket = MagicMock()
    mock_secure_socket = MagicMock()

    mock_socket.__enter__.return_value = mock_socket

    mock_context.wrap_socket.return_value.__enter__.return_value = (
        mock_secure_socket
    )

    return mock_context, mock_socket, mock_secure_socket


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
@patch("scanner.ssl_checker.ssl.create_default_context")
def test_valid_ssl_certificate(
    mock_context,
    mock_connection,
    mock_resolve
):

    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    context, mock_socket, secure_socket = setup_mock_tls()

    mock_context.return_value = context
    mock_connection.return_value = mock_socket

    expiry = datetime.now(timezone.utc) + timedelta(days=365)

    secure_socket.getpeercert.return_value = {
        "notAfter": expiry.strftime("%b %d %H:%M:%S %Y %Z")
    }

    result = check_ssl("https://example.com")

    assert result["status"] == "Valid"
    assert result["hostname"] == "example.com"
    assert result["days_remaining"] > 0

    # Verify that the validated IP is used.
    mock_connection.assert_called_once_with(
        (PUBLIC_IP, 443),
        timeout=10
    )

    # Verify that the original hostname is used for TLS.
    context.wrap_socket.assert_called_once_with(
        mock_socket,
        server_hostname="example.com"
    )


def test_non_https_website():

    result = check_ssl("http://example.com")

    assert result["status"] == "Not Secure"
    assert result["message"] == "Website does not use HTTPS."


def test_invalid_hostname():

    result = check_ssl("https:///")

    assert result["status"] == "Error"
    assert result["message"] == "Invalid hostname."


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
@patch("scanner.ssl_checker.ssl.create_default_context")
def test_invalid_certificate(
    mock_context,
    mock_connection,
    mock_resolve
):

    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    error = ssl.SSLCertVerificationError(
        1, "certificate verification failed"
    )

    error.verify_code = 10
    error.verify_message = "Certificate verification failed"

    context, mock_socket, secure_socket = setup_mock_tls()

    mock_context.return_value = context
    mock_connection.return_value = mock_socket

    context.wrap_socket.return_value.__enter__.side_effect = error

    result = check_ssl("https://example.com")

    assert result["status"] == "Invalid"
    assert result["verify_code"] == 10
    assert result["verify_message"] == "Certificate verification failed"


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
def test_connection_timeout(mock_connection, mock_resolve):

    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    mock_connection.side_effect = socket.timeout()

    result = check_ssl("https://example.com")

    assert result["status"] == "Error"
    assert result["message"] == "Connection timed out."


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
def test_connection_failure(mock_connection, mock_resolve):

    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    mock_connection.side_effect = OSError("Connection refused")

    result = check_ssl("https://example.com")

    assert result["status"] == "Error"
    assert result["message"] == (
        "Unable to establish a verified TLS connection."
    )


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
@patch("scanner.ssl_checker.ssl.create_default_context")
def test_hostname_verification_failure(
    mock_context,
    mock_connection,
    mock_resolve
):

    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    error = ssl.SSLCertVerificationError(
        1, "hostname mismatch"
    )

    error.verify_code = 62
    error.verify_message = "Hostname mismatch"

    context, mock_socket, secure_socket = setup_mock_tls()

    mock_context.return_value = context
    mock_connection.return_value = mock_socket

    context.wrap_socket.return_value.__enter__.side_effect = error

    result = check_ssl("https://example.com")

    assert result["status"] == "Invalid"
    assert result["verify_message"] == "Hostname mismatch"

@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
def test_dns_resolution_failure(mock_connection, mock_resolve):
    mock_resolve.return_value = (
        False, "Could not resolve the website hostname.",
        None, None, []
    )

    result = check_ssl("https://example.com")

    assert result["status"] == "Error"
    mock_connection.assert_not_called()


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
def test_empty_dns_response(mock_connection, mock_resolve):
    mock_resolve.return_value = (
        True, "URL is valid.", "example.com", 443, []
    )

    result = check_ssl("https://example.com")

    assert result["status"] == "Error"
    assert result["message"] == (
        "Could not resolve the website hostname."
    )
    mock_connection.assert_not_called()


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
@patch("scanner.ssl_checker.ssl.create_default_context")
def test_socket_closes_after_successful_tls(
    mock_context, mock_connection, mock_resolve
):
    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    context, mock_socket, secure_socket = setup_mock_tls()
    mock_context.return_value = context
    mock_connection.return_value = mock_socket

    expiry = datetime.now(timezone.utc) + timedelta(days=365)
    secure_socket.getpeercert.return_value = {
        "notAfter": expiry.strftime("%b %d %H:%M:%S %Y %Z")
    }

    result = check_ssl("https://example.com")

    assert result["status"] == "Valid"
    mock_socket.__exit__.assert_called_once()
    context.wrap_socket.return_value.__exit__.assert_called_once()


@patch("scanner.ssl_checker.resolve_public_addresses")
@patch("scanner.ssl_checker.socket.create_connection")
@patch("scanner.ssl_checker.ssl.create_default_context")
def test_socket_closes_after_certificate_failure(
    mock_context, mock_connection, mock_resolve
):
    mock_resolve.return_value = public_resolution(
        "https://example.com"
    )

    context, mock_socket, secure_socket = setup_mock_tls()
    mock_context.return_value = context
    mock_connection.return_value = mock_socket

    error = ssl.SSLCertVerificationError(
        1, "certificate verification failed"
    )
    error.verify_code = 10
    error.verify_message = "Certificate verification failed"

    context.wrap_socket.return_value.__enter__.side_effect = error

    result = check_ssl("https://example.com")

    assert result["status"] == "Invalid"
    assert result["verify_code"] == 10
    mock_socket.__exit__.assert_called_once()
