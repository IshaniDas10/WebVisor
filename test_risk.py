
from scanner.risk_analyzer import calculate_security_score


sample_results = {
    "headers": {
        "Content-Security-Policy": {
            "status": "Missing",
            "recommendation": "Configure CSP."
        },
        "Strict-Transport-Security": {
            "status": "Missing",
            "recommendation": "Configure HSTS."
        },
        "X-Content-Type-Options": {
            "status": "Configured",
            "recommendation": "No action required."
        }
    },

    "cookies": [
        {
            "name": "session_id",
            "issues": [
                "HttpOnly flag is missing."
            ]
        }
    ],

    "ssl": {
        "status": "Valid"
    }
}


report = calculate_security_score(sample_results)


print("\n===== WebVisor Risk Assessment =====")

print("Security Score:", report["score"], "/ 100")
print("Security Rating:", report["rating"])
print("Total Findings:", report["total_findings"])

print("\n===== Severity Summary =====")

for severity, count in report["severity_counts"].items():
    print(f"{severity}: {count}")

print("\n===== Security Findings =====")

for finding in report["findings"]:
    print("\nCategory:", finding["category"])
    print("Name:", finding["name"])
    print("Severity:", finding["severity"])
    print("Issue:", finding["issue"])
    print("Recommendation:", finding["recommendation"])
