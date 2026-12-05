
import { NavLink } from "react-router-dom";
import {
  ShieldCheck,
  LayoutDashboard,
  ScanSearch,
  FileBarChart,
  GitCompareArrows,
  Lightbulb,
  Settings,
  CircleHelp,
  Activity
} from "lucide-react";

const navigation = [
  { name: "Dashboard", path: "/", icon: LayoutDashboard },
  { name: "Scanner", path: "/scanner", icon: ScanSearch },
  { name: "Reports", path: "/reports", icon: FileBarChart },
  { name: "Compare", path: "/compare", icon: GitCompareArrows },
  { name: "Insights", path: "/insights", icon: Lightbulb }
];

function Sidebar() {
  return (
    <aside className="sidebar" aria-label="Main sidebar">
      <div className="brand">
        <div className="brand-icon" aria-hidden="true">
          <ShieldCheck size={25} />
        </div>
        <div>
          <h2>WebVisor</h2>
          <span>SECURITY INTELLIGENCE</span>
        </div>
      </div>

      <div className="sidebar-label">WORKSPACE</div>

      <nav className="navigation" aria-label="Main navigation">
        {navigation.map(({ name, path, icon: Icon }) => (
          <NavLink
            key={path}
            to={path}
            end={path === "/"}
            aria-label={name}
            title={name}
            className={({ isActive }) =>
              `nav-link ${isActive ? "active" : ""}`
            }
          >
            <Icon size={19} aria-hidden="true" />
            <span>{name}</span>
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-bottom">
        <div className="system-card">
          <div className="system-icon" aria-hidden="true">
            <Activity size={17} />
          </div>
          <div>
            <strong>Local environment</strong>
            <span>Development mode</span>
          </div>
          <span className="status-dot" />
        </div>

        <a
          className="nav-link secondary-link"
          href="mailto:support@webvisor.local"
          aria-label="Help and Support"
          title="Help and Support"
        >
          <CircleHelp size={18} aria-hidden="true" />
          <span>Help &amp; Support</span>
        </a>

        <div className="sidebar-footer">
          <Settings size={15} aria-hidden="true" />
          <span>WebVisor · v1.0.0</span>
        </div>
      </div>
    </aside>
  );
}

export default Sidebar;
