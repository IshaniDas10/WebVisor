
from scanner.url_validator import validate_url

test_urls = [
    "https://example.com",
    "http://localhost:5000",
    "http://127.0.0.1",
    "http://192.168.1.1",
    "ftp://example.com",
    "https://example.com:8080"
]

print("\n===== WebVisor URL Validation =====")

for url in test_urls:
    is_valid, message = validate_url(url)

    print(f"\nURL: {url}")
    print(f"Result: {'ALLOWED' if is_valid else 'BLOCKED'}")
    print(f"Reason: {message}")
