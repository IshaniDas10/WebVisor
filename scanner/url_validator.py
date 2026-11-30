
import socket
import ipaddress
from urllib.parse import urlparse


def validate_url(url):

    try:
        # 1. Parse the submitted URL
        parsed = urlparse(url)

        # 2. Allow only HTTP and HTTPS
        if parsed.scheme not in ("http", "https"):
            return False, "Only HTTP and HTTPS URLs are allowed."

        # 3. Make sure a hostname exists
        hostname = parsed.hostname

        if not hostname:
            return False, "Invalid URL: hostname is missing."

        # 4. Reject embedded usernames or passwords
        if parsed.username or parsed.password:
            return False, "URLs containing credentials are not allowed."

        # 5. Restrict ports
        if parsed.port not in (None, 80, 443):
            return False, "Only ports 80 and 443 are allowed."

        # 6. Block local hostnames
        hostname = hostname.rstrip(".").lower()

        if (
            hostname == "localhost"
            or hostname.endswith(".localhost")
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
        ):
            return False, "Local and internal hostnames are blocked."

        # 7. Resolve hostname to IP addresses
        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )

        # 8. Reject private, loopback and other non-public IPs
        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False, "Private or non-public IP addresses are blocked."

        return True, "URL is valid."

    except ValueError:
        return False, "Invalid URL or port."

    except socket.gaierror:
        return False, "Could not resolve the website hostname."

    except Exception:
        return False, "URL validation failed."
