from scanner.ssl_checker import check_ssl

target = "https://example.com"

result = check_ssl(target)

print("\n===== WebVisor TLS Security Check =====")

for key, value in result.items():
    print(f"{key}: {value}")