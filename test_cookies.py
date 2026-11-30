
from scanner.cookie_checker import analyze_cookies


sample_cookies = [
    "session_id=abc123; Secure; HttpOnly; SameSite=Strict; Path=/",
    "user_token=xyz456; Path=/",
    "test_cookie=hello; Secure; SameSite=None; Path=/"
]

results = analyze_cookies(sample_cookies)

print("\n===== WebVisor Cookie Security Check =====")

for cookie in results:
    print(f"\nCookie: {cookie['name']}")
    print("Status:", cookie["status"])
    print("Secure:", cookie.get("secure"))
    print("HttpOnly:", cookie.get("httponly"))
    print("SameSite:", cookie.get("samesite"))

    for issue in cookie["issues"]:
        print("Issue:", issue)
