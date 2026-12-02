
const STORAGE_KEY = "webvisor_scan_history";
const MAX_HISTORY = 50;

export function getScanHistory() {
  try {
    const history = localStorage.getItem(STORAGE_KEY);
    return history ? JSON.parse(history) : [];
  } catch (error) {
    console.error("Could not read scan history:", error);
    return [];
  }
}

export function saveScanReport(report) {
  const history = getScanHistory();

  const record = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    scannedAt: new Date().toISOString(),
    target: report.target,
    score: report.risk.score,
    rating: report.risk.rating,
    totalFindings: report.risk.total_findings,
    report,
  };

  const updatedHistory = [record, ...history].slice(0, MAX_HISTORY);

  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(updatedHistory));

    // Notify other components that scan history has changed.
    window.dispatchEvent(new Event("webvisor-scan-history-updated"));

    return record;
  } catch (error) {
    console.error("Could not save scan history:", error);
    throw new Error("Scan completed, but the report could not be saved locally.");
  }
}
