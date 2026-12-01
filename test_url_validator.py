
import pytest

from scanner.url_validator import validate_url


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://example.com", True),
        ("http://example.com", True),
        ("http://localhost:5000", False),
        ("http://127.0.0.1", False),
        ("http://192.168.1.1", False),
        ("ftp://example.com", False),
        ("https://example.com:8080", False),
    ],
)
def test_validate_url(url, expected):
    is_valid, message = validate_url(url)

    assert is_valid == expected, (
        f"Unexpected result for {url}: {message}"
    )
