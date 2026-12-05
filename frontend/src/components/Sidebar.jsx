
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
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-icon">
          <ShieldCheck size={25} />
        </div>
        <div>
          <h2>WebVisor</h2>
          <span>SECURITY INTELLIGENCE</span>
        </div>
      </div>

      <div className="sidebar-label">WORKSPACE</div>

      <nav className="navigation">
        {navigation.map(({ name, path, icon: Icon }) => (
          <NavLink
            key={path}
            to={path}
            end={path === "/"}
            className={({ isActive }) =>
              `nav-link ${isActive ? "active" : ""}`
            }
          >
            <Icon size={19} />
            <span>{name}</span>
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-bottom">
        <div className="system-card">
          <div className="system-icon">
            <Activity size={17} />
          </div>
          <div>
            <strong>Local environment</strong>
            <span>Development mode</span>
          </div>
          <span className="status-dot" />
        </div>

        <a className="nav-link secondary-link" href="mailto:support@webvisor.local">
          <CircleHelp size={18} />
          <span>Help & Support</span>
        </a>

        <div className="sidebar-footer">
          <Settings size={15} />
          <span>WebVisor · v1.0.0</span>
        </div>
      </div>
    </aside>
  );
}

export default Sidebar;
