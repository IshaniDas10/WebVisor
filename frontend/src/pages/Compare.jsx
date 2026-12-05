
import { useState, useEffect } from "react";
import {
  GitCompareArrows,
  Globe,
  AlertTriangle,
  CheckCircle2,
  PlusCircle,
  Minus,
  TrendingUp,
  TrendingDown,
  Activity
} from "lucide-react";

import { getScanHistory } from "../services/scanHistory";

// Get the website hostname.
function getWebsiteHost(target) {
  try {
    return new URL(target).hostname.toLowerCase();
  } catch {
    return String(target || "").toLowerCase();
  }
}

// Safely retrieve findings from a saved report.
function getFindings(record) {
  const findings = record?.report?.risk?.findings;
  return Array.isArray(findings) ? findings : [];
}

// Generate a stable identity for each finding.
function getFindingKey(finding) {
  return [
    finding.category,
    finding.name
  ]
    .map(value => String(value || "").trim().toLowerCase())
    .join("::");
}

// Format scan dates.
function formatDate(date) {
  const parsed = new Date(date);

  if (Number.isNaN(parsed.getTime())) {
    return "Unknown date";
  }

  return parsed.toLocaleString();
}

// Get severity class safely.
function getSeverityClass(severity) {
  return String(severity || "unknown").toLowerCase();
}

function Compare() {
  const [reports, setReports] = useState(() => getScanHistory());
  const [selectedHost, setSelectedHost] = useState("");
  const [baselineId, setBaselineId] = useState("");
  const [latestId, setLatestId] = useState("");

  // Update scan history when a new scan is saved.
  useEffect(() => {
    function updateReports() {
      setReports(getScanHistory());
    }

    window.addEventListener(
      "webvisor-scan-history-updated",
      updateReports
    );

    return () => {
      window.removeEventListener(
        "webvisor-scan-history-updated",
        updateReports
      );
    };
  }, []);

  // Get unique websites from saved scan history.
  const websites = [
    ...new Set(
      reports.map(report => getWebsiteHost(report.target))
    )
  ];

  const activeHost = websites.includes(selectedHost)
    ? selectedHost
    : websites[0] || "";

  // Get scans for the selected website.
  const siteReports = reports
    .filter(
      report => getWebsiteHost(report.target) === activeHost
    )
    .sort(
      (a, b) =>
        new Date(b.scannedAt).getTime() -
        new Date(a.scannedAt).getTime()
    );

  // Select previous and latest scans.
  const baselineScan =
    siteReports.find(report => report.id === baselineId) ||
    siteReports[1] ||
    null;

  const latestScan =
    siteReports.find(report => report.id === latestId) ||
    siteReports[0] ||
    null;

  const canCompare =
    baselineScan &&
    latestScan &&
    baselineScan.id !== latestScan.id;

  let newFindings = [];
  let resolvedFindings = [];
  let unchangedFindings = [];
  let severityChangedFindings = [];

  let baselineScore = 0;
  let latestScore = 0;
  let scoreDifference = 0;

  // Compare the two selected scans.
  if (canCompare) {
    const oldFindings = getFindings(baselineScan);
    const currentFindings = getFindings(latestScan);

    const oldMap = new Map(
      oldFindings.map(finding => [
        getFindingKey(finding),
        finding
      ])
    );

    const currentMap = new Map(
      currentFindings.map(finding => [
        getFindingKey(finding),
        finding
      ])
    );

    // Findings appearing only in the latest scan.
    newFindings = currentFindings.filter(
      finding => !oldMap.has(getFindingKey(finding))
    );

    // Findings that existed before but disappeared.
    resolvedFindings = oldFindings.filter(
      finding => !currentMap.has(getFindingKey(finding))
    );

    // Compare findings that exist in both scans.
    currentFindings.forEach(finding => {
      const previousFinding = oldMap.get(
        getFindingKey(finding)
      );

      if (!previousFinding) return;

      const oldSeverity = String(
        previousFinding.severity || "Unknown"
      ).toLowerCase();

      const newSeverity = String(
        finding.severity || "Unknown"
      ).toLowerCase();

      if (oldSeverity === newSeverity) {
        unchangedFindings.push(finding);
      } else {
        severityChangedFindings.push({
          previous: previousFinding,
          current: finding
        });
      }
    });

    baselineScore = Number(
      baselineScan.score ??
      baselineScan.report?.risk?.score ??
      0
    );

    latestScore = Number(
      latestScan.score ??
      latestScan.report?.risk?.score ??
      0
    );

    scoreDifference = latestScore - baselineScore;
  }

  // Display a group of findings.
  function renderFindings(title, findings, type, Icon) {
    return (
      <div className={`finding-section ${type}`}>
        <div className="finding-section-heading">
          <Icon size={20} />

          <h3>{title}</h3>

          <span className="finding-count">
            {findings.length}
          </span>
        </div>

        {findings.length === 0 ? (
          <p className="finding-empty">
            No {title.toLowerCase()}.
          </p>
        ) : (
          <div className="comparison-findings">
            {findings.map((finding, index) => (
              <div
                className="comparison-finding"
                key={`${getFindingKey(finding)}-${index}`}
              >
                <div className="finding-topline">
                  <strong>{finding.name}</strong>

                  <span
                    className={`severity-badge ${getSeverityClass(
                      finding.severity
                    )}`}
                  >
                    {finding.severity || "Unknown"}
                  </span>
                </div>

                <span className="finding-category">
                  {finding.category || "Security Finding"}
                </span>

                <p>{finding.issue}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  // Display findings whose severity changed.
  function renderSeverityChanges() {
    return (
      <div className="finding-section severity-changed">
        <div className="finding-section-heading">
          <Activity size={20} />

          <h3>Severity Changed</h3>

          <span className="finding-count">
            {severityChangedFindings.length}
          </span>
        </div>

        {severityChangedFindings.length === 0 ? (
          <p className="finding-empty">
            No severity changes detected.
          </p>
        ) : (
          <div className="comparison-findings">
            {severityChangedFindings.map((item, index) => (
              <div
                className="comparison-finding"
                key={`${getFindingKey(item.current)}-${index}`}
              >
                <div className="finding-topline">
                  <strong>{item.current.name}</strong>

                  <span
                    className={`severity-badge ${getSeverityClass(
                      item.current.severity
                    )}`}
                  >
                    {item.current.severity || "Unknown"}
                  </span>
                </div>

                <span className="finding-category">
                  {item.current.category || "Security Finding"}
                </span>

                <p>
                  Previous severity:{" "}
                  <strong>
                    {item.previous.severity || "Unknown"}
                  </strong>
                </p>

                <p>
                  Current severity:{" "}
                  <strong>
                    {item.current.severity || "Unknown"}
                  </strong>
                </p>

                <p>{item.current.issue}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="page-container compare-page">

      {/* Page heading */}
      <div className="page-heading">
        <div>
          <h1>Scan Comparison</h1>

          <p>
            Compare security assessments and track improvements over time.
          </p>
        </div>
      </div>

      {/* Overview */}
      <div className="compare-overview">
        <div className="compare-icon">
          <GitCompareArrows size={28} />
        </div>

        <div>
          <h2>Security Progress Tracker</h2>

          <p>
            Identify new security risks, resolved issues and
            changes in your website security posture.
          </p>
        </div>
      </div>

      {/* Empty history state */}
      {reports.length === 0 ? (
        <div className="compare-empty">
          <Globe size={35} />

          <h2>No saved scans yet</h2>

          <p>
            Run a website security scan first. Your saved reports
            will appear here for comparison.
          </p>
        </div>
      ) : (
        <>
          {/* Scan selection */}
          <div className="compare-controls">
            <div className="compare-control-heading">
              <h2>Select scans</h2>

              <p>
                Choose two scans of the same website to compare.
              </p>
            </div>

            <div className="compare-select-grid">

              {/* Website selector */}
              <div className="compare-field">
                <label htmlFor="compare-website">
                  Website
                </label>

                <select
                  id="compare-website"
                  value={activeHost}
                  onChange={event => {
                    setSelectedHost(event.target.value);
                    setBaselineId("");
                    setLatestId("");
                  }}
                >
                  {websites.map(website => (
                    <option key={website} value={website}>
                      {website}
                    </option>
                  ))}
                </select>
              </div>

              {/* Baseline scan selector */}
              <div className="compare-field">
                <label htmlFor="baseline-scan">
                  Previous Scan (Baseline)
                </label>

                <select
                  id="baseline-scan"
                  value={baselineScan?.id || ""}
                  onChange={event => setBaselineId(event.target.value)}
                >
                  {siteReports.map(report => (
                    <option
                      key={report.id}
                      value={report.id}
                      disabled={report.id === latestScan?.id}
                    >
                      {formatDate(report.scannedAt)} — Score: {report.score}
                    </option>
                  ))}
                </select>
              </div>

              {/* Latest scan selector */}
              <div className="compare-field">
                <label htmlFor="latest-scan">
                  Latest Scan
                </label>

                <select
                  id="latest-scan"
                  value={latestScan?.id || ""}
                  onChange={event => setLatestId(event.target.value)}
                >
                  {siteReports.map(report => (
                    <option
                      key={report.id}
                      value={report.id}
                      disabled={report.id === baselineScan?.id}
                    >
                      {formatDate(report.scannedAt)} — Score: {report.score}
                    </option>
                  ))}
                </select>
              </div>

            </div>

            {siteReports.length < 2 && (
              <p className="compare-hint">
                You need at least two saved scans of this website
                before a comparison can be performed.
              </p>
            )}
          </div>

          {/* Comparison results */}
          {canCompare ? (
            <div className="compare-results">

              <div className="compare-result-heading">
                <h2>{activeHost}</h2>

                <p>
                  Comparing {formatDate(baselineScan.scannedAt)}
                  {" "}with{" "}
                  {formatDate(latestScan.scannedAt)}
                </p>
              </div>

              {/* Score cards */}
              <div className="compare-score-grid">

                <div className="compare-score-card">
                  <span>Previous Score</span>

                  <strong>{baselineScore}/100</strong>

                  <p>
                    {baselineScan.rating ||
                      baselineScan.report?.risk?.rating ||
                      "Unknown"}
                  </p>
                </div>

                <div className="compare-score-card">
                  <span>Latest Score</span>

                  <strong>{latestScore}/100</strong>

                  <p>
                    {latestScan.rating ||
                      latestScan.report?.risk?.rating ||
                      "Unknown"}
                  </p>
                </div>

                <div className="compare-score-card">
                  <span>Score Change</span>

                  <strong
                    className={`score-change ${
                      scoreDifference > 0
                        ? "score-positive"
                        : scoreDifference < 0
                        ? "score-negative"
                        : ""
                    }`}
                  >
                    {scoreDifference > 0 ? "+" : ""}
                    {scoreDifference}
                  </strong>

                  <p>
                    {scoreDifference > 0
                      ? "Security score improved"
                      : scoreDifference < 0
                      ? "Security score decreased"
                      : "No score change"}
                  </p>
                </div>

              </div>

              {/* Finding summary */}
              <div className="compare-finding-summary">

                <div>
                  <strong>{newFindings.length}</strong>
                  <span>New Findings</span>
                </div>

                <div>
                  <strong>{resolvedFindings.length}</strong>
                  <span>Resolved Findings</span>
                </div>

                <div>
                  <strong>{unchangedFindings.length}</strong>
                  <span>Unchanged Findings</span>
                </div>

                <div>
                  <strong>{severityChangedFindings.length}</strong>
                  <span>Severity Changed</span>
                </div>

              </div>

              {/* Detailed findings */}
              <div className="compare-detail-sections">

                {renderFindings(
                  "New Findings",
                  newFindings,
                  "new-findings",
                  PlusCircle
                )}

                {renderFindings(
                  "Resolved Findings",
                  resolvedFindings,
                  "resolved-findings",
                  CheckCircle2
                )}

                {renderFindings(
                  "Unchanged Findings",
                  unchangedFindings,
                  "unchanged-findings",
                  Minus
                )}

                {renderSeverityChanges()}

              </div>
            </div>
          ) : (
            <div className="compare-empty">
              <GitCompareArrows size={35} />

              <h2>Choose two different scans</h2>

              <p>
                Select a baseline scan and a latest scan of the
                same website to see your security progress.
              </p>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export default Compare;
