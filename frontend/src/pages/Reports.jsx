
import { useState } from "react";
import { FileText, Globe, ArrowUpRight } from "lucide-react";
import { getScanHistory } from "../services/scanHistory";

function Reports() {
  const [reports] = useState(getScanHistory);
  const [selectedReport, setSelectedReport] = useState(null);

  return (
    <section className="reports-page">
      <span className="eyebrow">WEBVISOR / REPORTS</span>

      <h1>Security Reports</h1>

      <p>
        Review your previous website security assessments
        and their findings.
      </p>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Scan History</h3>
            <p>{reports.length} saved report(s)</p>
          </div>
        </div>

        {reports.length === 0 ? (
          <p>No reports available. Run a scan to generate your first report.</p>
        ) : (
          <div className="scan-list">
            {reports.map((item) => (
              <div className="scan-row" key={item.id}>
                <div className="domain-info">
                  <div className="domain-icon">
                    <Globe size={18} />
                  </div>

                  <div>
                    <strong>{item.target}</strong>
                    <span>
                      {new Date(item.scannedAt).toLocaleString()}
                    </span>
                    <span>
                      {item.totalFindings} security finding(s)
                    </span>
                  </div>
                </div>

                <div className="scan-result">
                  <strong>{item.score}/100</strong>
                  <span
                    className={`result-status ${item.rating.toLowerCase()}`}
                  >
                    {item.rating}
                  </span>

                  <button
                    className="view-label"
                    onClick={() => setSelectedReport(item)}
                  >
                    View <ArrowUpRight size={14} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {selectedReport && (
        <div className="panel report-detail">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">REPORT DETAILS</span>
              <h3>{selectedReport.target}</h3>
            </div>

            <button
              className="view-label"
              onClick={() => setSelectedReport(null)}
            >
              Close
            </button>
          </div>

          <div className="scan-summary">
            <div className="result-card">
              <span>Risk Score</span>
              <strong>{selectedReport.score}/100</strong>
              <small>{selectedReport.rating}</small>
            </div>

            <div className="result-card">
              <span>Total Findings</span>
              <strong>{selectedReport.totalFindings}</strong>
            </div>

            <div className="result-card">
              <span>HTTP Status</span>
              <strong>{selectedReport.report.status_code}</strong>
            </div>

            <div className="result-card">
              <span>TLS Status</span>
              <strong>{selectedReport.report.ssl.status}</strong>
            </div>
          </div>

          <h3>Security Findings</h3>

          {selectedReport.report.risk.findings.length === 0 ? (
            <p>No findings were reported by the current checks.</p>
          ) : (
            <div className="result-list">
              {selectedReport.report.risk.findings.map((finding, index) => (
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
        </div>
      )}
    </section>
  );
}

export default Reports;
