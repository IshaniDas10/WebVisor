
import socket
import ipaddress

from urllib.parse import urlparse


def resolve_public_addresses(url):

    try:
        # 1. Validate input
        if not isinstance(url, str) or not url:
            return False, "Invalid URL.", None, None, []

        if url != url.strip() or any(
            ord(character) < 32 or ord(character) == 127
            for character in url
        ):
            return (
                False,
                "URL contains invalid whitespace or characters.",
                None,
                None,
                []
            )

        # 2. Parse URL
        parsed = urlparse(url)

        # 3. Allow only HTTP and HTTPS
        if parsed.scheme not in ("http", "https"):
            return (
                False,
                "Only HTTP and HTTPS URLs are allowed.",
                None,
                None,
                []
            )

        # 4. Validate hostname
        hostname = parsed.hostname

        if not hostname:
            return (
                False,
                "Invalid URL: hostname is missing.",
                None,
                None,
                []
            )

        # 5. Reject embedded credentials
        if parsed.username is not None or parsed.password is not None:
            return (
                False,
                "URLs containing credentials are not allowed.",
                None,
                None,
                []
            )

        # 6. Enforce scheme-specific ports
        port = parsed.port

        if parsed.scheme == "http" and port not in (None, 80):
            return (
                False,
                "HTTP URLs may only use port 80.",
                None,
                None,
                []
            )

        if parsed.scheme == "https" and port not in (None, 443):
            return (
                False,
                "HTTPS URLs may only use port 443.",
                None,
                None,
                []
            )

        port = port or (443 if parsed.scheme == "https" else 80)

        # 7. Normalize hostname
        hostname = hostname.rstrip(".").lower()

        if not hostname:
            return False, "Invalid hostname.", None, None, []

        # 8. Block local and internal hostnames
        if (
            hostname == "localhost"
            or hostname.endswith(".localhost")
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
        ):
            return (
                False,
                "Local and internal hostnames are blocked.",
                None,
                None,
                []
            )

        # 9. Convert internationalized hostnames to ASCII
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            return False, "Invalid hostname.", None, None, []

        # 10. Resolve hostname once
        addresses = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM
        )

        if not addresses:
            return (
                False,
                "Could not resolve the website hostname.",
                None,
                None,
                []
            )

        # 11. Check every resolved address
        validated_addresses = []

        for address in addresses:

            family = address[0]
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return (
                    False,
                    "Private or non-public IP addresses are blocked.",
                    None,
                    None,
                    []
                )

            validated_addresses.append((family, str(ip)))

        # Remove duplicate addresses while preserving order
        validated_addresses = list(dict.fromkeys(validated_addresses))

        return (
            True,
            "URL is valid.",
            hostname,
            port,
            validated_addresses
        )

    except socket.gaierror:
        return (
            False,
            "Could not resolve the website hostname.",
            None,
            None,
            []
        )

    except (ValueError, UnicodeError):
        return False, "Invalid URL or port.", None, None, []

    except OSError:
        return False, "URL validation failed.", None, None, []


def validate_url(url):

    is_valid, message, _, _, _ = resolve_public_addresses(url)

    return is_valid, message
