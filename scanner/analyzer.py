
def analyze_header(header, value):

    value = value.strip()

    if not value:
        return {
            "status": "Review",
            "recommendation": "The header is empty. Configure a valid policy."
        }

    # 1. Content Security Policy
    if header == "Content-Security-Policy":

        risky_directives = [
            "unsafe-inline",
            "unsafe-eval"
        ]

        if any(item in value.lower() for item in risky_directives) or "*" in value:
            return {
                "status": "Review",
                "recommendation": "Review CSP directives for overly permissive sources."
            }

        return {
            "status": "Configured",
            "recommendation": "Review the policy against your application's requirements."
        }

    # 2. HTTP Strict Transport Security
    elif header == "Strict-Transport-Security":

        try:
            max_age = None

            for directive in value.split(";"):
                directive = directive.strip()

                if directive.lower().startswith("max-age="):
                    max_age = int(directive.split("=", 1)[1])

            if max_age is None or max_age <= 0:
                raise ValueError

            return {
                "status": "Configured",
                "recommendation": "Review max-age and whether includeSubDomains is appropriate."
            }

        except ValueError:
            return {
                "status": "Review",
                "recommendation": "Configure a valid positive HSTS max-age."
            }

    # 3. X-Content-Type-Options
    elif header == "X-Content-Type-Options":

        if value.lower() == "nosniff":
            return {
                "status": "Configured",
                "recommendation": "The expected nosniff value is present."
            }

        return {
            "status": "Review",
            "recommendation": "Set the value to nosniff."
        }

    # 4. X-Frame-Options
    elif header == "X-Frame-Options":

        if value.upper() in ("DENY", "SAMEORIGIN"):
            return {
                "status": "Configured",
                "recommendation": "Review framing requirements for your application."
            }

        return {
            "status": "Review",
            "recommendation": "Use DENY or SAMEORIGIN, or configure CSP frame-ancestors."
        }

    # 5. Referrer-Policy
    elif header == "Referrer-Policy":

        safe_values = [
            "no-referrer",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin"
        ]

        if value.lower() in safe_values:
            return {
                "status": "Configured",
                "recommendation": "The policy uses a privacy-conscious value."
            }

        return {
            "status": "Review",
            "recommendation": "Review the policy to avoid exposing unnecessary referrer information."
        }

    # 6. Permissions-Policy
    elif header == "Permissions-Policy":

        return {
            "status": "Review",
            "recommendation": "Inspect the directives and restrict browser features not required by the application."
        }

    return {
        "status": "Review",
        "recommendation": "Manually review this header."
    }
