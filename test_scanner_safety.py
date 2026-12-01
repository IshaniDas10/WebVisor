
import pytest

from scanner.headers import scan_security_headers


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost",
        "http://127.0.0.1",
        "http://192.168.1.1",
        "ftp://example.com",
        "https://example.com:8080",
    ],
)
def test_unsafe_urls_are_blocked(url):
    result = scan_security_headers(url)

    assert "error" in result, (
        f"Unsafe URL was not blocked: {url}"
    )
