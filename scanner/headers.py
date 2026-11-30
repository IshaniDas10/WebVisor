
import requests
from urllib.parse import urljoin

from scanner.url_validator import validate_url
from scanner.analyzer import analyze_header
from scanner.cookie_checker import analyze_cookies


SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "description": "Helps protect against content injection and XSS.",
        "recommendation": "Configure a suitable Content-Security-Policy."
    },
    "Strict-Transport-Security": {
        "description": "Instructs browsers to use HTTPS.",
        "recommendation": "Configure HTTP Strict Transport Security."
    },
    "X-Content-Type-Options": {
        "description": "Helps prevent MIME-type sniffing.",
        "recommendation": "Set X-Content-Type-Options: nosniff."
    },
    "X-Frame-Options": {
        "description": "Helps protect against clickjacking.",
        "recommendation": "Configure an appropriate X-Frame-Options policy."
    },
    "Referrer-Policy": {
        "description": "Controls how much referrer information is shared.",
        "recommendation": "Configure a suitable Referrer-Policy."
    },
    "Permissions-Policy": {
        "description": "Controls access to browser features.",
        "recommendation": "Configure a suitable Permissions-Policy."
    }
}


def scan_security_headers(url):

    # Step 1: Validate the submitted URL
    is_valid, message = validate_url(url)

    if not is_valid:
        return {"error": message}

    current_url = url
    response = None

    try:
        # Step 2: Follow redirects manually
        for _ in range(6):

            # Validate every redirect destination
            is_valid, message = validate_url(current_url)

            if not is_valid:
                return {
                    "error": f"Unsafe redirect blocked: {message}"
                }

            response = requests.get(
                current_url,
                timeout=10,
                allow_redirects=False,
                stream=True
            )

            # Step 3: Check for redirects
            if response.status_code in (301, 302, 303, 307, 308):

                location = response.headers.get("Location")

                if not location:
                    break

                next_url = urljoin(current_url, location)

                response.close()
                response = None
                current_url = next_url

            else:
                break

        else:
            return {"error": "Too many redirects. Scan stopped."}

        if response is None:
            return {"error": "Could not complete the request."}

        # Step 4: Inspect and analyze security headers
        results = {}

        for header, details in SECURITY_HEADERS.items():

            if header in response.headers:

                value = response.headers[header]
                analysis = analyze_header(header, value)

                results[header] = {
                    "status": analysis["status"],
                    "value": value,
                    "description": details["description"],
                    "recommendation": analysis["recommendation"]
                }

            else:

                results[header] = {
                    "status": "Missing",
                    "value": None,
                    "description": details["description"],
                    "recommendation": details["recommendation"]
                }

        # Step 5: Collect cookie security information
        try:
            set_cookie_headers = response.raw.headers.getlist(
                "Set-Cookie"
            )
        except AttributeError:
            set_cookie_headers = []

        cookie_results = analyze_cookies(set_cookie_headers)

        # Step 6: Return the complete scan result
        return {
            "status_code": response.status_code,
            "final_url": current_url,
            "headers": results,
            "cookies": cookie_results
        }

    except requests.RequestException:
        return {
            "error": "Unable to connect to the target website."
        }

    finally:
        if response is not None:
            response.close()
