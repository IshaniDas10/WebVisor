
import ssl
import certifi
import requests

from unittest.mock import patch, MagicMock


def test_ssl_default_verify_paths():
    paths = ssl.get_default_verify_paths()

    assert paths is not None
    assert paths.cafile or paths.capath or paths.openssl_cafile


def test_certifi_bundle_exists():
    certificate_path = certifi.where()

    assert certificate_path
    assert certificate_path.endswith(".pem")


@patch("requests.get")
def test_https_verification_success(mock_get):
    mock_response = MagicMock()
    mock_response.status_code = 200

    mock_get.return_value = mock_response

    response = requests.get(
        "https://example.com",
        timeout=10
    )

    assert response.status_code == 200

    mock_get.assert_called_once_with(
        "https://example.com",
        timeout=10
    )


@patch("requests.get")
def test_https_connection_failure(mock_get):
    mock_get.side_effect = requests.exceptions.ConnectionError(
        "Connection failed"
    )

    try:
        requests.get(
            "https://example.com",
            timeout=10
        )
        assert False, "Expected a connection error."

    except requests.exceptions.RequestException:
        pass


@patch("requests.get")
def test_https_timeout(mock_get):
    mock_get.side_effect = requests.exceptions.Timeout(
        "Request timed out"
    )

    try:
        requests.get(
            "https://example.com",
            timeout=10
        )
        assert False, "Expected a timeout."

    except requests.exceptions.Timeout:
        pass
