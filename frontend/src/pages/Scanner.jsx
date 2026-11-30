
import { useState } from "react";
import { scanWebsite } from "../services/api";
import { saveScanReport } from "../services/scanHistory";

function Scanner() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState(null);

  async function handleScan(event) {
    event.preventDefault();

    setLoading(true);
    setError("");
    setReport(null);

    try {
      // Step 1: Send the target URL to the Flask backend.
      const results = await scanWebsite(url.trim());

      // Step 2: Display the generated report immediately.
      setReport(results);

      // Step 3: Save the report to browser localStorage.
      // A storage error should not hide a successful scan report.
      try {
        saveScanReport(results);
      } catch (storageError) {
        console.error("Could not save scan history:", storageError);
      }

    } catch (err) {
      setError(err.message || "Unable to complete the scan.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="scanner-page">
      <span className="eyebrow">WEBVISOR / SCANNER</span>

      <h1>Website Security Scanner</h1>

      <p>
        Analyze website security configurations, TLS certificates,
        HTTP headers and cookie attributes.
      </p>

      <form className="scanner-form" onSubmit={handleScan}>
        <label htmlFor="website-url">Target website</label>

        <div className="scanner-input-group">
          <input
            id="website-url"
            type="url"
            placeholder="https://example.com"
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            required
          />

          <button type="submit" disabled={loading}>
            {loading ? "Scanning..." : "Start Scan"}
          </button>
        </div>
      </form>

      {loading && (
        <p className="scan-loading">
          Analyzing website security. Please wait...
        </p>
      )}

      {error && (
        <div className="scan-error" role="alert">
          {error}
        </div>
      )}

      {report && (
        <div className="scan-results">
          <h2>Scan Report</h2>

          <p>
            <strong>Target:</strong> {report.target}
          </p>

          <div className="scan-summary">
            <div className="result-card">
              <span>Risk Score</span>
              <strong>{report.risk.score}/100</strong>
              <small>{report.risk.rating}</small>
            </div>

            <div className="result-card">
              <span>HTTP Status</span>
              <strong>{report.status_code}</strong>
            </div>

            <div className="result-card">
              <span>TLS Status</span>
              <strong>{report.ssl.status}</strong>
            </div>

            <div className="result-card">
              <span>Total Findings</span>
              <strong>{report.risk.total_findings}</strong>
            </div>
          </div>

          <h3>Security Headers</h3>

          <div className="result-list">
            {Object.entries(report.headers).map(([name, details]) => (
              <div className="result-row" key={name}>
                <strong>{name}</strong>
                <span>{details.status}</span>

                {details.recommendation && (
                  <p>{details.recommendation}</p>
                )}
              </div>
            ))}
          </div>

          <h3>Security Findings</h3>

          {report.risk.findings.length === 0 ? (
            <p>No findings were reported by the current checks.</p>
          ) : (
            <div className="result-list">
              {report.risk.findings.map((finding, index) => (
                <div
                  className="result-row"
                  key={`${finding.name}-${index}`}
                >
                  <strong>{finding.name}</strong>
                  <span>{finding.severity}</span>
                  <p>{finding.issue}</p>
                  <p>{finding.recommendation}</p>
                </div>
              ))}
            </div>
          )}

          <h3>TLS Certificate</h3>

          <div className="result-card">
            <p>Status: {report.ssl.status}</p>
            <p>Hostname: {report.ssl.hostname}</p>
            <p>Expiry: {report.ssl.expiry_date}</p>
            <p>Days remaining: {report.ssl.days_remaining}</p>
            <p>{report.ssl.message}</p>
          </div>

          <h3>Cookie Analysis</h3>

          <p>
            {report.cookies.length === 0
              ? "No cookies were detected in this scan response."
              : `${report.cookies.length} cookie(s) detected.`}
          </p>
        </div>
      )}
    </section>
  );
}

export default Scanner;
