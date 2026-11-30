
from scanner.headers import scan_security_headers

target = "https://example.com"

results = scan_security_headers(target)

print("\n===== WebVisor Security Scan =====")

if "error" in results:
    print("Scan failed:", results["error"])

else:
    print("Target:", results["final_url"])
    print("Status code:", results["status_code"])

    # Display security headers
    print("\n===== Security Headers =====")

    for header, details in results["headers"].items():

        print(f"\n{header}: {details['status']}")

        if details["value"]:
            print("Value:", details["value"])

        print("Recommendation:", details["recommendation"])

    # Display cookie security results
    print("\n===== Cookie Security Check =====")

    if not results["cookies"]:
        print("No cookies were set by the target website.")

    else:
        for cookie in results["cookies"]:

            print(f"\nCookie: {cookie['name']}")
            print("Status:", cookie["status"])
            print("Secure:", cookie.get("secure"))
            print("HttpOnly:", cookie.get("httponly"))
            print("SameSite:", cookie.get("samesite"))

            for issue in cookie["issues"]:
                print("Issue:", issue)
