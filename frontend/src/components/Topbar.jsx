
import { Bell, Search, ShieldCheck } from "lucide-react";

function Topbar() {
  return (
    <header className="topbar">
      <div className="breadcrumb">
        <span>Workspace</span>
        <span className="breadcrumb-divider">/</span>
        <strong>Security Overview</strong>
      </div>

      <div className="topbar-actions">
        <div className="environment-badge">
          <span className="status-dot" />
          Local environment
        </div>

        <button className="icon-button" aria-label="Search">
          <Search size={18} />
        </button>

        <button className="icon-button" aria-label="Notifications">
          <Bell size={18} />
        </button>

        <div className="profile-avatar">
          <ShieldCheck size={19} />
        </div>
      </div>
    </header>
  );
}

export default Topbar;
