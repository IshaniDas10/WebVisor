
import ipaddress
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3

from scanner.url_validator import resolve_public_addresses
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


def _request_pinned(url, hostname, port, validated_ip):
    """
    Connect directly to an IP address that has already been validated.

    The original hostname is retained for the HTTP Host header,
    HTTPS SNI, and TLS certificate hostname verification.
    """

    parsed = urlsplit(url)

    # Build the HTTP request target without the hostname or fragment.
    request_target = parsed.path or "/"

    if parsed.query:
        request_target += "?" + parsed.query

    # Preserve the original hostname in the Host header.
    try:
        ip = ipaddress.ip_address(hostname)

        if ip.version == 6:
            host_header = f"[{hostname}]"
        else:
            host_header = hostname

    except ValueError:
        host_header = hostname

    headers = {
        "Host": host_header,
        "User-Agent": "WebVisor/1.0"
    }

    if parsed.scheme == "https":

        pool = urllib3.HTTPSConnectionPool(
            host=validated_ip,
            port=port,
            server_hostname=hostname,
            assert_hostname=hostname,
            cert_reqs="CERT_REQUIRED",
            ca_certs=certifi.where(),
            timeout=urllib3.Timeout(total=10),
            maxsize=1,
            retries=False
        )

    else:

        pool = urllib3.HTTPConnectionPool(
            host=validated_ip,
            port=port,
            timeout=urllib3.Timeout(total=10),
            maxsize=1,
            retries=False
        )

    try:
        response = pool.urlopen(
            method="GET",
            url=request_target,
            headers=headers,
            redirect=False,
            retries=False,
            preload_content=False,
            timeout=urllib3.Timeout(total=10)
        )

        return response, pool

    except Exception:
        pool.close()
        raise


def scan_security_headers(url):

    current_url = url
    response = None
    connection_pool = None

    try:

        # Follow redirects manually.
        for redirect_number in range(6):

            # Resolve and validate the hostname for THIS request.
            is_valid, message, hostname, port, addresses = (
                resolve_public_addresses(current_url)
            )

            if not is_valid:

                if redirect_number > 0:
                    return {
                        "error": f"Unsafe redirect blocked: {message}"
                    }

                return {"error": message}

            if not addresses:
                return {
                    "error": "Could not resolve the website hostname."
                }

            # Connect only to an IP returned by our validation step.
            validated_ip = addresses[0][1]

            response, connection_pool = _request_pinned(
                current_url,
                hostname,
                port,
                validated_ip
            )

            # Check whether the response is a redirect.
            if response.status in (301, 302, 303, 307, 308):

                location = response.headers.get("Location")

                if not location:
                    break

                next_url = urljoin(current_url, location)

                response.close()
                connection_pool.close()

                response = None
                connection_pool = None

                current_url = next_url

            else:
                break

        else:
            return {
                "error": "Too many redirects. Scan stopped."
            }

        if response is None:
            return {
                "error": "Could not complete the request."
            }

        # Analyze security headers.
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

        # Collect Set-Cookie headers.
        set_cookie_headers = response.headers.getlist("Set-Cookie")

        cookie_results = analyze_cookies(set_cookie_headers)

        return {
            "status_code": response.status,
            "final_url": current_url,
            "headers": results,
            "cookies": cookie_results
        }

    except (urllib3.exceptions.HTTPError, OSError, ValueError):
        return {
            "error": "Unable to connect to the target website."
        }

    finally:

        if response is not None:
            response.close()

        if connection_pool is not None:
            connection_pool.close()
