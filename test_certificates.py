
import ssl
import certifi
import requests

print("\n===== WebVisor Certificate Diagnostics =====")

print("\n1. Python SSL default paths:")
print(ssl.get_default_verify_paths())

print("\n2. Certifi certificate bundle:")
print(certifi.where())

print("\n3. Testing HTTPS using Requests:")

try:
    response = requests.get(
        "https://example.com",
        timeout=10
    )

    print("Status:", response.status_code)
    print("HTTPS verification: Successful")

except requests.exceptions.RequestException as error:
    print("HTTPS verification failed:", error)
