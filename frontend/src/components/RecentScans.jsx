
import { useEffect, useState } from "react";
import { Globe, ArrowUpRight } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { getScanHistory } from "../services/scanHistory";

function RecentScans() {
  const [scans, setScans] = useState(getScanHistory);
  const navigate = useNavigate();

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

  return (
    <section className="panel recent-panel">
      <div className="panel-heading">
        <div>
          <h3>Recent scans</h3>
          <p>Your latest website security assessments</p>
        </div>

        <button
          className="view-label"
          onClick={() => navigate("/reports")}
        >
          View all <ArrowUpRight size={14} />
        </button>
      </div>

      <div className="scan-list">
        {scans.length === 0 ? (
          <p>No scans yet. Run your first security assessment!</p>
        ) : (
          scans.slice(0, 5).map((scan) => (
            <div className="scan-row" key={scan.id}>
              <div className="domain-info">
                <div className="domain-icon">
                  <Globe size={18} />
                </div>

                <div>
                  <strong>{scan.target}</strong>
                  <span>
                    {new Date(scan.scannedAt).toLocaleString()}
                  </span>
                </div>
              </div>

              <div className="scan-result">
                <strong>{scan.score}/100</strong>
                <span
                  className={`result-status ${scan.rating.toLowerCase()}`}
                >
                  {scan.rating}
                </span>
              </div>
            </div>
          ))
        )}
      </div>
    </section>
  );
}

export default RecentScans;
