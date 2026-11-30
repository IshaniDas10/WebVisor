
import ssl
import socket
import certifi
from datetime import datetime, timezone
from urllib.parse import urlparse


def check_ssl(url):

    parsed = urlparse(url)

    if parsed.scheme != "https":
        return {
            "status": "Not Secure",
            "message": "Website does not use HTTPS."
        }

    hostname = parsed.hostname

    if not hostname:
        return {
            "status": "Error",
            "message": "Invalid hostname."
        }

    port = parsed.port or 443

    try:

        context = ssl.create_default_context(
    cafile=certifi.where()
)

        with socket.create_connection(
            (hostname, port),
            timeout=10
        ) as sock:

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
