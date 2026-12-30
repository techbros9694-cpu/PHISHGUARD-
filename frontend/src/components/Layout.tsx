import { useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  FileText,
  FileUp,
  History,
  LayoutDashboard,
  Link2,
  Menu,
  ScanSearch,
  ShieldCheck,
  Smartphone,
  X,
} from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';

const NAV_GROUPS = [
  {
    label: 'Analyze',
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true, soon: false },
      { to: '/url-scanner', label: 'URL Scanner', icon: Link2, end: false, soon: false },
      { to: '/deep-scan', label: 'Deep Scan', icon: ScanSearch, end: false, soon: true },
      { to: '/file-scanner', label: 'File Scanner', icon: FileUp, end: false, soon: true },
      { to: '/apk-scanner', label: 'Android APK Scanner', icon: Smartphone, end: false, soon: true },
    ],
  },
  {
    label: 'Library',
    items: [
      { to: '/history', label: 'Scan History', icon: History, end: false, soon: false },
      { to: '/reports', label: 'Detailed Reports', icon: FileText, end: false, soon: false },
    ],
  },
];

export function Layout() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { scans } = useScanHistory();
  const { pathname } = useLocation();

  // Close the mobile drawer when the route changes.
  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!mobileOpen) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen]);

  return (
    <>
      <div className="scene" aria-hidden="true">
        <span className="scene__form scene__form--cloud" />
        <span className="scene__form scene__form--pearl" />
        <span className="scene__form scene__form--wave" />
        <span className="scene__form scene__form--pane" />
      </div>

      <div className="app-shell">
        <a className="skip-link" href="#main-content">
          Skip to main content
        </a>

        <aside className={`sidebar${mobileOpen ? ' sidebar--open' : ''}`} aria-label="Main navigation">
          <div className="sidebar__brand">
            <Link to="/" className="brand-lockup" aria-label="PHISHGUARD home">
              <img
                className="brand-logo"
                src="/logo.png"
                alt=""
                width="168"
                height="168"
                draggable={false}
              />
            </Link>
            <button
              type="button"
              className="icon-button sidebar__close"
              aria-label="Close navigation menu"
              onClick={() => setMobileOpen(false)}
            >
              <X size={20} aria-hidden="true" />
            </button>
          </div>

          <nav className="sidebar__nav">
            {NAV_GROUPS.map((group) => (
              <div className="nav-group" key={group.label}>
                <p className="nav-group__label">{group.label}</p>
                <ul>
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const showCount = item.to === '/history' && scans.length > 0;
                    return (
                      <li key={item.to}>
                        <NavLink
                          to={item.to}
                          end={item.end}
                          className={({ isActive }) => `nav-link${isActive ? ' nav-link--active' : ''}`}
                        >
                          <Icon size={18} aria-hidden="true" />
                          <span className="nav-link__label">{item.label}</span>
                          {item.soon ? <span className="nav-badge">Soon</span> : null}
                          {showCount ? (
                            <span className="nav-count" aria-label={`${scans.length} saved scans`}>
                              {scans.length}
                            </span>
                          ) : null}
                        </NavLink>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </nav>

          <div className="sidebar__footer">
            <div className="sidebar-note">
              <ShieldCheck size={17} aria-hidden="true" />
              <div>
                <strong>Private by design</strong>
                <span>Submitted links are inspected as text only, never opened.</span>
              </div>
            </div>
          </div>
        </aside>

        {mobileOpen ? (
          <button
            type="button"
            className="sidebar-backdrop"
            aria-label="Close navigation menu"
            onClick={() => setMobileOpen(false)}
          />
        ) : null}

        <div className="app-frame">
          <header className="mobile-topbar">
            <button
              type="button"
              className="icon-button"
              aria-label="Open navigation menu"
              aria-expanded={mobileOpen}
              onClick={() => setMobileOpen(true)}
            >
              <Menu size={22} aria-hidden="true" />
            </button>
            <div className="mobile-topbar__brand">
              <img
                className="mobile-topbar__logo"
                src="/logo.png"
                alt=""
                width="36"
                height="36"
                draggable={false}
              />
              <span>PHISHGUARD</span>
            </div>
            <span className="pill pill--muted mobile-topbar__pill">Static analysis</span>
          </header>

          <main id="main-content" className="main-content" tabIndex={-1}>
            <div className="route-stage" key={pathname}>
              <Outlet />
            </div>
          </main>
        </div>
      </div>
    </>
  );
}
