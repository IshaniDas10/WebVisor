
from scanner.headers import scan_security_headers
from scanner.ssl_checker import check_ssl
from scanner.risk_analyzer import calculate_security_score


def run_full_scan(url):

    """
    Run all WebVisor security checks and generate
    one combined security assessment.
    """

    # Step 1: Run HTTP header and cookie checks
    scan_results = scan_security_headers(url)

    # Stop if the HTTP scan failed
    if "error" in scan_results:
        return {
            "error": scan_results["error"]
        }

    # Step 2: Check TLS certificate
    ssl_results = check_ssl(scan_results["final_url"])

    scan_results["ssl"] = ssl_results

    # Step 3: Generate risk assessment
    risk_report = calculate_security_score(scan_results)

    # Step 4: Combine all results
    return {
        "target": scan_results["final_url"],
        "status_code": scan_results["status_code"],
        "headers": scan_results["headers"],
        "cookies": scan_results["cookies"],
        "ssl": scan_results["ssl"],
        "risk": risk_report
    }
