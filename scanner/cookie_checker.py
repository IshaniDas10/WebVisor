
from http.cookies import SimpleCookie


def analyze_cookies(set_cookie_headers):
    """
    Analyze Set-Cookie headers for common security attributes.
    This is a heuristic check, not a complete cookie security audit.
    """

    results = []

    for cookie_header in set_cookie_headers:

        cookie = SimpleCookie()

        try:
            cookie.load(cookie_header)
        except Exception:
            results.append({
                "name": "Unknown",
                "status": "Review",
                "issues": ["Could not parse this cookie."]
            })
            continue

        if not cookie:
            continue

        for name, morsel in cookie.items():

            issues = []

            # Check Secure
            if not morsel["secure"]:
                issues.append("Secure flag is missing.")

            # Check HttpOnly
            if not morsel["httponly"]:
                issues.append("HttpOnly flag is missing.")

            # Check SameSite
            same_site = morsel["samesite"].lower()

            if not same_site:
                issues.append("SameSite attribute is missing.")

            elif same_site not in ["strict", "lax", "none"]:
                issues.append("SameSite attribute has an invalid value.")

            elif same_site == "none" and not morsel["secure"]:
                issues.append("SameSite=None requires the Secure flag.")

            results.append({
                "name": name,
                "status": "Review" if issues else "Configured",
                "secure": bool(morsel["secure"]),
                "httponly": bool(morsel["httponly"]),
                "samesite": morsel["samesite"] or "Not specified",
                "domain": morsel["domain"] or "Host-only",
                "path": morsel["path"] or "/",
                "issues": issues
            })

    return results
