# WebVisor

**A Website Security Misconfiguration Scanner**

WebVisor is a web-based security assessment tool that checks publicly accessible websites for common security misconfigurations. It combines a Python Flask scanning engine with a React dashboard to present security findings, risk scores, and recommendations.

> WebVisor is an educational security assessment project. It is not a replacement for a professional security audit or penetration test.

## Features

- **Security Headers Analysis** — Checks common HTTP security headers, including Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
- **Cookie Security Analysis** — Reviews cookie attributes such as Secure, HttpOnly, and SameSite.
- **TLS/SSL Certificate Validation** — Checks certificate validity and hostname verification.
- **Risk Assessment** — Calculates a security score, rating, and severity breakdown from detected findings.
- **URL Validation** — Restricts scanning to HTTP and HTTPS URLs and validates resolved IP addresses.
- **Redirect Handling** — Follows redirects with validation and a request limit.
- **DNS-Pinned Connections** — Connects using a validated IP address to reduce DNS rebinding risks.
- **Interactive Dashboard** — Displays scan results, findings, and recent scan history.
- **Report Export** — Exports scan reports in PDF and JSON formats.

## Technology Stack

### Backend
- Python
- Flask
- urllib3
- Requests
- Certifi

### Frontend
- React
- Vite
- React Router
- GSAP
- Lucide React
- jsPDF

### Testing
- pytest

## Project Structure

```text
WebVisor/
│
├── app.py
├── requirements.txt
├── scanner/
│   ├── analyzer.py
│   ├── cookie_checker.py
│   ├── headers.py
│   ├── risk_analyzer.py
│   ├── scan_engine.py
│   ├── ssl_checker.py
│   ├── url_validator.py
│   └── __init__.py
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── layouts/
│   │   ├── pages/
│   │   ├── services/
│   │   └── styles/
│   ├── package.json
│   └── vite.config.js
│
├── logs/
├── static/
├── templates/
│
├── test_certificates.py
├── test_cookies.py
├── test_full_scan.py
├── test_pinned_connection.py
├── test_risk.py
├── test_scanner.py
├── test_scanner_safety.py
├── test_ssl.py
└── test_url_validator.py
```

## Installation and Setup

### Prerequisites

- Python 3.11 recommended
- Node.js and npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/IshaniDas10/WebVisor.git
cd WebVisor
```

### 2. Set up the Python backend

Create and activate a virtual environment.

**Windows PowerShell:**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

Install the backend dependencies:

```powershell
python -m pip install -r requirements.txt
```

### 3. Set up the React frontend

Open a terminal in the project directory and run:

```powershell
cd frontend
npm install
```

## Running the Application

WebVisor requires the Flask backend and React frontend to run separately during development.

### Terminal 1 — Start Flask

From the project root:

```powershell
python app.py
```

The backend runs at:

`http://127.0.0.1:5000`

### Terminal 2 — Start React

From the frontend directory:

```powershell
npm run dev
```

Open the local URL printed by Vite in your browser.

The Vite development server proxies `/api` requests to the Flask backend.

## API Documentation

### Health Check

**Endpoint:** `GET /api/health`

Checks whether the backend is running.

### Website Scan

**Endpoint:** `POST /api/scan`

**Content-Type:** `application/json`

Example request:

```json
{
  "url": "https://example.com"
}
```

The response includes:

- `target` — Final URL scanned.
- `status_code` — HTTP response status.
- `headers` — Security header findings.
- `cookies` — Cookie security analysis.
- `ssl` — TLS certificate information.
- `risk` — Overall security score, rating, and findings.

Example PowerShell request:

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:5000/api/scan" `
  -Method POST `
  -ContentType "application/json" `
  -Body '{"url":"https://example.com"}'
```

## Running Tests

From the project root, with the virtual environment activated:

```powershell
python -m pip install pytest
python -m pytest -v
```

The project currently has **120 passing tests**, covering:

- URL validation and DNS resolution
- Security header scanning
- Redirect handling
- TLS certificate verification
- Cookie security attributes
- Risk scoring and input validation
- Safe connection handling

## Security Considerations

WebVisor includes safeguards intended to reduce unsafe scanning behavior:

- Only HTTP and HTTPS schemes are accepted.
- Non-public IP addresses are rejected during URL validation.
- DNS results are checked before making connections.
- Connections use validated IP addresses.
- Redirect destinations are validated before following them.
- Redirects and network requests are limited.

These safeguards reduce certain risks, including server-side request forgery (SSRF) and DNS rebinding scenarios. They do not guarantee complete protection against every network-level attack or deployment misconfiguration.

## Limitations

- WebVisor checks selected security configurations; it does not perform a complete penetration test.
- Security scores are heuristic indicators, not formal security ratings.
- A missing security header does not automatically mean a website is vulnerable.
- Findings should be manually reviewed in their application context.
- Scanning is limited to the checks implemented in the project.

## Responsible Use

Use WebVisor only on websites and systems you own or have explicit permission to assess.

Do not use it to scan systems without authorization.

## Future Improvements

Potential areas for further development:

- Additional security checks
- Improved report visualizations
- Enhanced scan history and dashboard statistics
- More detailed remediation guidance
- Deployment and production hardening

## Author

**Ishani Das**

B.Tech Computer Science and Engineering
GitHub: [IshaniDas10](https://github.com/IshaniDas10)

---

*Built as a cybersecurity learning and portfolio project.*
