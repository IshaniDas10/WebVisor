
from scanner.scan_engine import run_full_scan


target = "https://example.com"

report = run_full_scan(target)


print("\n========== WEBVISOR FULL SECURITY REPORT ==========")

if "error" in report:

    print("Scan failed:", report["error"])

else:

    print("\nTarget:", report["target"])
    print("HTTP Status:", report["status_code"])

    # TLS results
    print("\n========== TLS SECURITY ==========")

    print("Status:", report["ssl"].get("status"))
    print("Hostname:", report["ssl"].get("hostname"))
    print("Expiry Date:", report["ssl"].get("expiry_date"))
    print("Days Remaining:", report["ssl"].get("days_remaining"))

    # Risk assessment
    print("\n========== RISK ASSESSMENT ==========")

    print("Score:", report["risk"]["score"], "/ 100")
    print("Rating:", report["risk"]["rating"])
    print("Total Findings:", report["risk"]["total_findings"])

    # Header summary
    print("\n========== SECURITY HEADERS ==========")

    for header, details in report["headers"].items():
        print(header, ":", details["status"])

    # Cookie summary
    print("\n========== COOKIE SECURITY ==========")

    if not report["cookies"]:
        print("No cookies detected.")

    else:
        for cookie in report["cookies"]:
            print(
                cookie["name"],
                ":",
                cookie["status"]
            )

    # Findings
    print("\n========== SECURITY FINDINGS ==========")

    for finding in report["risk"]["findings"]:

        print("\nIssue:", finding["issue"])
        print("Severity:", finding["severity"])
        print("Recommendation:", finding["recommendation"])
