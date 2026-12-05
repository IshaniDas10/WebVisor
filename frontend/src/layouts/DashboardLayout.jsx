
import { Outlet, useLocation } from "react-router-dom";
import { useLayoutEffect, useRef } from "react";
import gsap from "gsap";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";

function DashboardLayout() {
  const location = useLocation();
  const pageContentRef = useRef(null);

  useLayoutEffect(() => {
    const page = pageContentRef.current;

    if (!page) return;

    // Respect accessibility preferences.
    const prefersReducedMotion = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    if (prefersReducedMotion) {
      gsap.set(page, { clearProps: "all" });
      return;
    }

    const context = gsap.context(() => {
      gsap.fromTo(
        page,
        {
          opacity: 0,
          y: 12
        },
        {
          opacity: 1,
          y: 0,
          duration: 0.4,
          ease: "power2.out",
          clearProps: "transform,opacity"
        }
      );
    }, page);

    return () => context.revert();
  }, [location.pathname]);

  return (
    <div className="app-shell">
      <Sidebar />

      <main className="main-area">
        <Topbar />

        <div className="page-content" ref={pageContentRef}>
          <Outlet />
        </div>
      </main>
    </div>
  );
}

export default DashboardLayout;
