
import ssl
import socket
import certifi

from datetime import datetime, timezone
from urllib.parse import urlparse

from scanner.url_validator import resolve_public_addresses


def check_ssl(url):

    parsed = urlparse(url)

    if parsed.scheme != "https":
        return {
            "status": "Not Secure",
            "message": "Website does not use HTTPS."
        }

    if not parsed.hostname:
        return {
            "status": "Error",
            "message": "Invalid hostname."
        }

    # Step 1: Resolve and validate the destination.
    is_valid, message, hostname, port, addresses = (
        resolve_public_addresses(url)
    )

    if not is_valid:
        return {
            "status": "Error",
            "message": message
        }

    if not addresses:
        return {
            "status": "Error",
            "message": "Could not resolve the website hostname."
        }

    # Step 2: Select an already validated IP.
    validated_ip = addresses[0][1]

    try:

        # Step 3: Create a trusted TLS context.
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        # Step 4: Connect directly to the validated IP.
        with socket.create_connection(
            (validated_ip, port),
            timeout=10
        ) as sock:

            # Step 5: Preserve the original hostname for SNI
            # and certificate hostname verification.
            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                expiry_date = datetime.strptime(
                    certificate["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                remaining_days = (
                    expiry_date - datetime.now(timezone.utc)
                ).days

                return {
                    "status": "Valid",
                    "hostname": hostname,
                    "expiry_date": expiry_date.isoformat(),
                    "days_remaining": remaining_days,
                    "message": "TLS certificate verified successfully."
                }

    except ssl.SSLCertVerificationError as error:

        return {
            "status": "Invalid",
            "message": str(error),
            "verify_code": error.verify_code,
            "verify_message": error.verify_message
        }

    except (socket.timeout, TimeoutError):

        return {
            "status": "Error",
            "message": "Connection timed out."
        }

    except (OSError, ssl.SSLError, ValueError):

        return {
            "status": "Error",
            "message": "Unable to establish a verified TLS connection."
        }
