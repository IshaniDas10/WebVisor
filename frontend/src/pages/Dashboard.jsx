
import { useEffect, useState } from "react";

import {
  ShieldCheck,
  Globe,
  AlertTriangle,
  Activity,
  ArrowUpRight,
  ScanSearch
} from "lucide-react";

import { useNavigate } from "react-router-dom";
import StatCard from "../components/StatCard";
import RecentScans from "../components/RecentScans";
import { getScanHistory } from "../services/scanHistory";

function Dashboard() {
  const navigate = useNavigate();
  const [scans, setScans] = useState(getScanHistory);

  useEffect(() => {
    function refreshScanHistory() {
      setScans(getScanHistory());
    }

    window.addEventListener(
      "webvisor-scan-history-updated",
      refreshScanHistory
    );

    return () => {
      window.removeEventListener(
        "webvisor-scan-history-updated",
        refreshScanHistory
      );
    };
  }, []);

  const totalScans = scans.length;

  const totalFindings = scans.reduce(
    (total, scan) => total + scan.totalFindings,
    0
  );

  const averageScore = totalScans > 0
    ? Math.round(
        scans.reduce((total, scan) => total + scan.score, 0) / totalScans
      )
    : "—";

  return (
    <div className="dashboard">
      <section className="welcome-section">
        <div>
          <div className="eyebrow">
            <span className="status-dot" />
            SECURITY INTELLIGENCE PLATFORM
          </div>

          <h1>Security Overview</h1>

          <p>
            Monitor website security configurations, identify
            weaknesses and understand your security posture.
          </p>
        </div>

        <button
          className="primary-button"
          onClick={() => navigate("/scanner")}
        >
          <ScanSearch size={18} />
          Start a scan
          <ArrowUpRight size={16} />
        </button>
      </section>

      <section className="overview-grid">
        <StatCard
          title="Websites scanned"
          value={totalScans}
          description="Total saved scan reports"
          icon={Globe}
          tone="blue"
        />

        <StatCard
          title="Security findings"
          value={totalFindings}
          description="Findings across saved reports"
          icon={AlertTriangle}
          tone="orange"
        />

        <StatCard
          title="Average security score"
          value={totalScans > 0 ? `${averageScore}/100` : "—"}
          description="Across all saved reports"
          icon={ShieldCheck}
          tone="green"
        />

        <StatCard
          title="System status"
          value="Ready"
          description="WebVisor API integration"
          icon={Activity}
          tone="purple"
        />
      </section>

      <section className="content-grid">
        <RecentScans />

        <section className="panel quick-panel">
          <div className="quick-icon">
            <ShieldCheck size={25} />
          </div>

          <h3>Run a security assessment</h3>

          <p>
            Check HTTP security headers, TLS certificates
            and cookie configurations on an authorized website.
          </p>

          <button
            className="secondary-button"
            onClick={() => navigate("/scanner")}
          >
            Open scanner
            <ArrowUpRight size={16} />
          </button>

          <div className="quick-footer">
            <span className="status-dot" />
            Ready for a new assessment
          </div>
        </section>
      </section>

      <div className="disclaimer">
        <ShieldCheck size={15} />
        Dashboard statistics are calculated from locally saved scan reports.
      </div>
    </div>
  );
}

export default Dashboard;

