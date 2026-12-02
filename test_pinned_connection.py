
from unittest.mock import MagicMock, patch, ANY

import certifi

from scanner.headers import _request_pinned


PUBLIC_IP = "93.184.216.34"


@patch("scanner.headers.urllib3.HTTPSConnectionPool")
def test_https_connects_to_validated_ip_with_hostname_verification(
    mock_pool_class
):
    pool = MagicMock()
    response = MagicMock()

    pool.urlopen.return_value = response
    mock_pool_class.return_value = pool

    result, returned_pool = _request_pinned(
        "https://example.com/security?check=1#section",
        "example.com",
        443,
        PUBLIC_IP
    )

    # Connection goes to the validated IP.
    mock_pool_class.assert_called_once()

    config = mock_pool_class.call_args.kwargs

    assert config["host"] == PUBLIC_IP
    assert config["port"] == 443

    # Original hostname is preserved for HTTPS.
    assert config["server_hostname"] == "example.com"
    assert config["assert_hostname"] == "example.com"

    # Certificate verification remains enabled.
    assert config["cert_reqs"] == "CERT_REQUIRED"
    assert config["ca_certs"] == certifi.where()

    # Request uses the correct path and original Host header.
    request = pool.urlopen.call_args.kwargs

    assert request["method"] == "GET"
    assert request["url"] == "/security?check=1"
    assert request["headers"]["Host"] == "example.com"

    assert request["redirect"] is False
    assert request["retries"] is False
    assert request["preload_content"] is False

    assert result is response
    assert returned_pool is pool


@patch("scanner.headers.urllib3.HTTPConnectionPool")
def test_http_connects_to_validated_ip(mock_pool_class):

    pool = MagicMock()
    response = MagicMock()

    pool.urlopen.return_value = response
    mock_pool_class.return_value = pool

    result, returned_pool = _request_pinned(
        "http://example.com/test",
        "example.com",
        80,
        PUBLIC_IP
    )

    config = mock_pool_class.call_args.kwargs

    assert config["host"] == PUBLIC_IP
    assert config["port"] == 80

    request = pool.urlopen.call_args.kwargs

    assert request["url"] == "/test"
    assert request["headers"]["Host"] == "example.com"

    assert result is response
    assert returned_pool is pool


@patch("scanner.headers.urllib3.HTTPSConnectionPool")
def test_failed_connection_closes_pool(mock_pool_class):

    pool = MagicMock()
    pool.urlopen.side_effect = OSError("Connection failed")

    mock_pool_class.return_value = pool

    try:
        _request_pinned(
            "https://example.com",
            "example.com",
            443,
            PUBLIC_IP
        )
        assert False, "Expected connection failure."

    except OSError:
        pass

    pool.close.assert_called_once()
