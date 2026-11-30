
def calculate_security_score(scan_results):

    """
    Calculate a heuristic website security score out of 100.

    This score evaluates only the checks performed by WebVisor.
    It is not a complete measurement of website security.
    """

    score = 100
    findings = []

    # Severity-based deductions
    deductions = {
        "High": 15,
        "Medium": 8,
        "Low": 3
    }

    # --------------------------------
    # 1. Analyze security headers
    # --------------------------------

    headers = scan_results.get("headers", {})

    for header, details in headers.items():

        status = details.get("status", "Review")

        if status == "Missing":

            severity = "High" if header in [
                "Content-Security-Policy",
                "Strict-Transport-Security"
            ] else "Medium"

            findings.append({
                "category": "Security Header",
                "name": header,
                "severity": severity,
                "issue": f"{header} is missing.",
                "recommendation": details.get("recommendation", "")
            })

        elif status == "Review":

            findings.append({
                "category": "Security Header",
                "name": header,
                "severity": "Medium",
                "issue": f"{header} requires configuration review.",
                "recommendation": details.get("recommendation", "")
            })

    # --------------------------------
    # 2. Analyze cookie security
    # --------------------------------

    cookies = scan_results.get("cookies", [])

    for cookie in cookies:

        for issue in cookie.get("issues", []):

            # Assign severity based on the missing attribute
            if "Secure" in issue or "HttpOnly" in issue:
                severity = "Medium"

            elif "SameSite" in issue:
                severity = "Low"

            else:
                severity = "Low"

            findings.append({
                "category": "Cookie Security",
                "name": cookie.get("name", "Unknown"),
                "severity": severity,
                "issue": issue,
                "recommendation": (
                    "Review the cookie configuration and apply "
                    "appropriate security attributes."
                )
            })

    # --------------------------------
    # 3. Analyze TLS certificate status
    # --------------------------------

    ssl_result = scan_results.get("ssl", {})

    ssl_status = ssl_result.get("status")

    if ssl_status == "Not Secure":

        findings.append({
            "category": "TLS Security",
            "name": "HTTPS",
            "severity": "High",
            "issue": "The target does not use HTTPS.",
            "recommendation": "Enable HTTPS with a valid TLS certificate."
        })

    elif ssl_status not in ["Valid", None]:

        findings.append({
            "category": "TLS Security",
            "name": "TLS Certificate",
            "severity": "High",
            "issue": "TLS certificate verification failed.",
            "recommendation": (
                "Inspect the certificate, hostname and certificate chain."
            )
        })

    # --------------------------------
    # 4. Calculate total deductions
    # --------------------------------

    for finding in findings:

        score -= deductions[finding["severity"]]

    # Keep score between 0 and 100
    score = max(0, min(100, score))

    # --------------------------------
    # 5. Determine security rating
    # --------------------------------

    if score >= 90:
        rating = "Excellent"

    elif score >= 75:
        rating = "Good"

    elif score >= 50:
        rating = "Needs Improvement"

    else:
        rating = "Poor"

    # --------------------------------
    # 6. Count findings by severity
    # --------------------------------

    severity_counts = {
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for finding in findings:
        severity_counts[finding["severity"]] += 1

    return {
        "score": score,
        "rating": rating,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings
    }

