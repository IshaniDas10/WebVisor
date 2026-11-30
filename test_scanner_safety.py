
from scanner.headers import scan_security_headers

test_urls = [
    "http://localhost",
    "http://127.0.0.1",
    "http://192.168.1.1",
    "ftp://example.com",
    "https://example.com:8080"
]

print("\n===== WebVisor Safety Tests =====")

for url in test_urls:

    result = scan_security_headers(url)

    print(f"\nTarget: {url}")

    if "error" in result:
        print("Result: BLOCKED")
        print("Reason:", result["error"])
    else:
        print("Result: SCANNED")
