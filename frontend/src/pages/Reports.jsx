
import { useEffect, useState } from "react";
import { Globe, ArrowUpRight, Download } from "lucide-react";
import jsPDF from "jspdf";
import { getScanHistory } from "../services/scanHistory";

function Reports() {
  const [reports, setReports] = useState(getScanHistory);
  const [selectedReport, setSelectedReport] = useState(null);

  useEffect(() => {
    function refreshReports() {
      setReports(getScanHistory());
    }

    window.addEventListener(
      "webvisor-scan-history-updated",
      refreshReports
    );

    return () => {
      window.removeEventListener(
        "webvisor-scan-history-updated",
        refreshReports
      );
    };
  }, []);

  function exportJSON(item) {
    if (!item) return;

    const data = JSON.stringify(item.report, null, 2);
    const blob = new Blob([data], { type: "application/json" });
    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = `webvisor-${new URL(item.target).hostname}-report.json`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
  }

  function exportPDF(item) {
    if (!item) return;

    const doc = new jsPDF();
    const report = item.report;
    const pageWidth = doc.internal.pageSize.getWidth();
    const pageHeight = doc.internal.pageSize.getHeight();
    const margin = 15;
    const contentWidth = pageWidth - margin * 2;
    let y = 20;

    function addText(text, fontSize = 10, gap = 7) {
      doc.setFontSize(fontSize);

      const lines = doc.splitTextToSize(
        String(text ?? "N/A"),
        contentWidth
      );

      if (y + lines.length * 6 > pageHeight - margin) {
        doc.addPage();
        y = 20;
      }

      doc.text(lines, margin, y);
      y += lines.length * 6 + gap;
    }

    doc.setFont("helvetica", "bold");
    addText("WEBVISOR SECURITY REPORT", 18, 12);

    doc.setFont("helvetica", "normal");
    addText(`Target: ${item.target}`);
    addText(`Scan Date: ${new Date(item.scannedAt).toLocaleString()}`);
    addText(`Risk Score: ${item.score}/100`);
    addText(`Risk Rating: ${item.rating}`);
    addText(`HTTP Status: ${report.status_code}`);
    addText(`TLS Status: ${report.ssl.status}`, 10, 12);

    doc.setFont("helvetica", "bold");
    addText("SECURITY FINDINGS", 14, 8);

    doc.setFont("helvetica", "normal");

    const findings = report.risk.findings || [];

    if (findings.length === 0) {
      addText("No security findings were reported.");
    } else {
      findings.forEach((finding, index) => {
        addText(`${index + 1}. ${finding.name}`, 11, 3);
        addText(`Severity: ${finding.severity}`);
        addText(`Issue: ${finding.issue}`);
        addText(`Recommendation: ${finding.recommendation}`, 10, 10);
      });
    }

    const hostname = new URL(item.target).hostname;
    doc.save(`webvisor-${hostname}-report.pdf`);
  }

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

                  <button
                    className="view-label"
                    onClick={() => exportJSON(item)}
                  >
                    <Download size={14} /> JSON
                  </button>

                  <button
                    className="view-label"
                    onClick={() => exportPDF(item)}
                  >
                    <Download size={14} /> PDF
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
