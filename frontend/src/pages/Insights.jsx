
import { useEffect, useMemo, useState } from "react";
import {
  Lightbulb,
  ShieldCheck,
  AlertTriangle,
  TrendingUp,
  TrendingDown,
  Minus,
  Globe,
  CheckCircle2,
  Clock
} from "lucide-react";

import { getScanHistory } from "../services/scanHistory";

function getHost(target) {
  try {
    return new URL(target).hostname;
  } catch {
    return target || "Unknown website";
  }
}

function formatDate(date) {
  const parsed = new Date(date);

  if (Number.isNaN(parsed.getTime())) {
    return "Unknown date";
  }

  return parsed.toLocaleString();
}

function getSeverityClass(severity) {
  return severity?.toLowerCase() || "low";
}

function Insights() {
  const [scans, setScans] = useState(getScanHistory);

  useEffect(() => {
    function refreshHistory() {
      setScans(getScanHistory());
    }

    window.addEventListener(
      "webvisor-scan-history-updated",
      refreshHistory
    );

    return () => {
      window.removeEventListener(
        "webvisor-scan-history-updated",
        refreshHistory
      );
    };
  }, []);

  const latestScan = scans[0];

  const findings = latestScan?.report?.risk?.findings || [];

  const severityCounts = useMemo(() => {
    return findings.reduce(
      (counts, finding) => {
        const severity = finding.severity;

        if (Object.hasOwn(counts, severity)) {
          counts[severity]++;
        }

        return counts;
      },
      { High: 0, Medium: 0, Low: 0 }
    );
  }, [findings]);

  const score = latestScan?.score ??
    latestScan?.report?.risk?.score ?? 0;

  const website = latestScan
    ? getHost(latestScan.target)
    : "No website scanned";

  const prioritizedFindings = useMemo(() => {
    const priority = {
      High: 1,
      Medium: 2,
      Low: 3
    };

    return [...findings].sort(
      (a, b) =>
        (priority[a.severity] || 4) -
        (priority[b.severity] || 4)
    );
  }, [findings]);

  const scoreHistory = useMemo(() => {
    if (!latestScan) return [];

    const host = getHost(latestScan.target);

    return scans
      .filter((scan) => getHost(scan.target) === host)
      .slice(0, 10)
      .reverse();
  }, [scans, latestScan]);

  const highestScore = Math.max(
    ...scoreHistory.map((scan) => scan.score ?? 0),
    1
  );

  const previousScore = scoreHistory.length > 1
    ? scoreHistory[scoreHistory.length - 2].score
    : null;

  const scoreDifference = previousScore !== null
    ? score - previousScore
    : null;

  if (!latestScan) {
    return (
      <div className="page-container insights-page">
        <span className="eyebrow">WEBVISOR / INSIGHTS</span>

        <h1>Security Intelligence</h1>

        <p>
          Understand security weaknesses and prioritize improvements.
        </p>

        <section className="panel insights-empty">
          <ShieldCheck size={42} />

          <h2>No security insights available</h2>

          <p>
            Run your first website security scan to generate
            security insights and recommendations.
          </p>

          <a href="/scanner" className="primary-button">
            Start your first scan
          </a>
        </section>
      </div>
    );
  }

  return (
    <div className="page-container insights-page">

      <section className="insights-header">
        <div>
          <span className="eyebrow">WEBVISOR / INSIGHTS</span>

          <h1>Security Intelligence</h1>

          <p>
            Understand your website's security posture,
            identify important weaknesses and prioritize fixes.
          </p>
        </div>

        <div className="insights-target">
          <Globe size={18} />
          <span>{website}</span>
        </div>
      </section>

      {/* Security posture */}

      <section className="insights-posture panel">
        <div className="posture-icon">
          <ShieldCheck size={28} />
        </div>

        <div className="posture-content">
          <span className="eyebrow">LATEST SECURITY POSTURE</span>

          <h2>{latestScan.rating}</h2>

          <p>
            Latest assessment recorded on{" "}
            {formatDate(latestScan.scannedAt)}
          </p>
        </div>

        <div className="posture-score">
          <strong>{score}</strong>
          <span>/100</span>
          <small>Security Score</small>
        </div>
      </section>

      {/* Risk breakdown */}

      <section className="insights-section">
        <div className="section-heading">
          <div>
            <h2>Risk Breakdown</h2>
            <p>Security findings grouped by severity.</p>
          </div>
        </div>

        <div className="insights-risk-grid">
          {[
            {
              name: "High",
              count: severityCounts.High,
              description: "Requires priority attention"
            },
            {
              name: "Medium",
              count: severityCounts.Medium,
              description: "Should be reviewed"
            },
            {
              name: "Low",
              count: severityCounts.Low,
              description: "Recommended improvements"
            }
          ].map((item) => (
            <div
              className={`panel risk-card ${getSeverityClass(item.name)}`}
              key={item.name}
            >
              <span>{item.name} Severity</span>
              <strong>{item.count}</strong>
              <small>{item.description}</small>
            </div>
          ))}
        </div>
      </section>

      {/* Priority findings */}

      <section className="insights-section">
        <div className="section-heading">
          <div>
            <h2>Priority Security Issues</h2>
            <p>
              Findings ordered by severity from your latest scan.
            </p>
          </div>

          <span className="insights-count">
            {findings.length} finding(s)
          </span>
        </div>

        <div className="panel insights-findings">
          {prioritizedFindings.length === 0 ? (
            <div className="insights-success">
              <CheckCircle2 size={28} />
              <h3>No findings reported</h3>
              <p>
                None of the checks performed by WebVisor
                reported a security finding in this scan.
              </p>
            </div>
          ) : (
            prioritizedFindings.map((finding, index) => (
              <div
                className="insight-finding"
                key={`${finding.category}-${finding.name}-${index}`}
              >
                <div className="finding-topline">
                  <div className="finding-title">
                    <AlertTriangle size={18} />
                    <strong>{finding.name}</strong>
                  </div>

                  <span
                    className={`severity-badge ${getSeverityClass(
                      finding.severity
                    )}`}
                  >
                    {finding.severity}
                  </span>
                </div>

                <span className="finding-category">
                  {finding.category}
                </span>

                <p>{finding.issue}</p>

                <div className="insight-recommendation">
                  <Lightbulb size={17} />
                  <div>
                    <strong>Recommended action</strong>
                    <p>
                      {finding.recommendation ||
                        "Review this security configuration."}
                    </p>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      {/* Score trend */}

      <section className="insights-section">
        <div className="section-heading">
          <div>
            <h2>Security Score Trend</h2>
            <p>
              Score history for {website}, based on saved scans.
            </p>
          </div>
        </div>

        <div className="panel insights-trend">
          {scoreHistory.length === 1 ? (
            <p>
              One scan is available. Run another scan to start
              tracking security improvements.
            </p>
          ) : (
            <div className="trend-chart">
              {scoreHistory.map((scan) => (
                <div className="trend-item" key={scan.id}>
                  <strong>{scan.score}/100</strong>

                  <div className="trend-bar-container">
                    <div
                      className="trend-bar"
                      style={{
                        height: `${Math.max(
                          4,
                          ((scan.score ?? 0) / highestScore) * 100
                        )}%`
                      }}
                    />
                  </div>

                  <small>
                    {new Date(scan.scannedAt).toLocaleDateString()}
                  </small>
                </div>
              ))}
            </div>
          )}

          {scoreDifference !== null && (
            <div className="trend-summary">
              {scoreDifference > 0 ? (
                <TrendingUp size={19} />
              ) : scoreDifference < 0 ? (
                <TrendingDown size={19} />
              ) : (
                <Minus size={19} />
              )}

              <span>
                {scoreDifference > 0
                  ? `Score improved by ${scoreDifference} points`
                  : scoreDifference < 0
                    ? `Score decreased by ${Math.abs(scoreDifference)} points`
                    : "Score remained unchanged"}{" "}
                since the previous saved scan.
              </span>
            </div>
          )}
        </div>
      </section>

      <div className="insights-disclaimer">
        <Clock size={15} />
        Insights are generated from locally saved reports and only
        reflect the security checks currently performed by WebVisor.
      </div>

    </div>
  );
}

export default Insights;
