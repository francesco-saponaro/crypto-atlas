// The shell: the tinted L-frame (sidebar and top bar) and the white sheet each page sits on.
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { fetchServers, type Server } from "./api";
import { Mark } from "./Mark";
import { Link, paths, useRoute, type Route } from "./router";
import { isoDate, summarise } from "./inventory/derive";
import { ServersPage } from "./pages/ServersPage";
import { ServerPage } from "./pages/ServerPage";
import { CertificatesPage } from "./pages/CertificatesPage";
import { CertificatePage } from "./pages/CertificatePage";
import { ProblemsPage } from "./pages/ProblemsPage";
import { ApplicationsPage } from "./pages/ApplicationsPage";
import { ApplicationPage } from "./pages/ApplicationPage";

export type Load = { state: "loading" } | { state: "error"; message: string; lastGood: string | null } | { state: "ready"; servers: Server[]; at: Date };

// Which sidebar item each page belongs to
type Section = "servers" | "certificates" | "problems" | "applications";
const SECTION: Record<Route["page"], Section> = {
  servers: "servers",
  server: "servers",
  "not-found": "servers",
  certificates: "certificates",
  certificate: "certificates",
  problems: "problems",
  applications: "applications",
  application: "applications",
};
const TITLES: Record<Section, string> = { servers: "Servers", certificates: "Certificates", problems: "Problems", applications: "Applications" };
const SECTION_PATH: Record<Section, string> = { servers: paths.servers(), certificates: paths.certificates(), problems: paths.problems(), applications: paths.applications() };

export function App() {
  const route = useRoute();
  const [load, setLoad] = useState<Load>({ state: "loading" });
  const [menuOpen, setMenuOpen] = useState(false);
  const [crumb, setCrumb] = useState<string | null>(null); // the last step of the trail, set by detail pages

  const refresh = useCallback((signal?: AbortSignal) => {
    fetchServers(signal)
      .then((servers) => setLoad({ state: "ready", servers, at: new Date() }))
      .catch((error: unknown) => {
        if (signal?.aborted) return;
        setLoad((prev) => ({
          state: "error",
          message: error instanceof Error ? error.message : "Unknown error",
          lastGood: prev.state === "ready" ? prev.at.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }) : null,
        }));
      });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    refresh(controller.signal);
    return () => controller.abort();
  }, [refresh]);

  useEffect(() => {
    setMenuOpen(false);
    setCrumb(null);
  }, [route]);

  const summary = load.state === "ready" ? summarise(load.servers) : null;
  const section = SECTION[route.page];
  useEffect(() => {
    document.title = `${crumb ?? TITLES[section]} · Crypto Atlas`;
  });

  let page: ReactNode;
  switch (route.page) {
    case "servers":
      page = <ServersPage load={load} onRefresh={() => refresh()} />;
      break;
    case "server":
      page = <ServerPage load={load} id={route.id} onTitle={setCrumb} onRetry={() => refresh()} />;
      break;
    case "certificates":
      page = <CertificatesPage load={load} onRetry={() => refresh()} />;
      break;
    case "certificate":
      page = <CertificatePage load={load} fingerprint={route.fingerprint} onTitle={setCrumb} onRetry={() => refresh()} />;
      break;
    case "problems":
      page = <ProblemsPage load={load} />;
      break;
    case "applications":
      page = <ApplicationsPage />;
      break;
    case "application":
      page = <ApplicationPage id={route.id} onTitle={setCrumb} />;
      break;
    default:
      page = (
        <div className="state">
          <h1>Page not found</h1>
          <p>
            There's nothing at this address. <Link href={paths.servers()}>See all servers</Link>.
          </p>
        </div>
      );
  }

  return (
    <div className="app">
      <nav className={`sidebar${menuOpen ? " open" : ""}`} aria-label="Main">
        <div className="brand">
          <Mark />
          Crypto Atlas
          <button className="btn ghost menu-toggle" style={{ marginLeft: "auto" }} onClick={() => setMenuOpen(false)} aria-label="Close menu">
            Close
          </button>
        </div>
        <div className="scope">
          <b>Lab scope</b>
          <span>{summary ? `${summary.servers} servers in scope.json` : "scope.json"}</span>
        </div>
        <NavItem href={paths.servers()} current={section === "servers"} label="Servers">
          <rect x="2" y="2.5" width="12" height="4" rx="1" />
          <rect x="2" y="9.5" width="12" height="4" rx="1" />
          <path d="M4.5 4.5h.1M4.5 11.5h.1" />
        </NavItem>
        <NavItem href={paths.certificates()} current={section === "certificates"} label="Certificates">
          <rect x="2" y="2.5" width="12" height="9" rx="1" />
          <path d="M5 6h6M5 8.5h3.5M10.5 11.5v2.5l1.2-.8 1.3.8v-2.5" />
        </NavItem>
        <NavItem href={paths.problems()} current={section === "problems"} label="Problems">
          <path d="M8 2 14.5 13.5h-13z" />
          <path d="M8 6.5v3.2M8 11.6v.1" />
        </NavItem>
        <NavItem href={paths.applications()} current={section === "applications"} label="Applications">
          <rect x="2" y="2" width="5" height="5" rx="1" />
          <rect x="9" y="2" width="5" height="5" rx="1" />
          <rect x="2" y="9" width="5" height="5" rx="1" />
          <rect x="9" y="9" width="5" height="5" rx="1" />
        </NavItem>
        <div className="bottom">
          <span>Sensors: TLS probe, Nmap</span>
          <span>CycloneDX 1.6 CBOM</span>
        </div>
      </nav>

      <header className="topbar">
        <button className="btn menu-toggle" onClick={() => setMenuOpen(true)} aria-label="Open menu">
          Menu
        </button>
        <div className="crumbs">
          <span>Lab scope</span>
          <span aria-hidden="true">/</span>
          {crumb ? (
            <>
              <Link href={SECTION_PATH[section]}>{TITLES[section]}</Link>
              <span aria-hidden="true">/</span>
              <b className="truncate">{crumb}</b>
            </>
          ) : (
            <b>{TITLES[section]}</b>
          )}
        </div>
        <span className="spacer" />
        {load.state === "ready" && (
          <span className="fresh">
            <span className="dot" aria-hidden="true" />
            <span>
              <span className="long">Latest scan </span>
              {summary?.latestScan ? isoDate(summary.latestScan) : "none yet"}
            </span>
          </span>
        )}
        {load.state === "error" && (
          <span className="fresh">
            <span className="dot off" aria-hidden="true" />
            API unreachable
          </span>
        )}
      </header>

      <main className="sheet">
        <div className="canvas">{page}</div>
      </main>
    </div>
  );
}

function NavItem({ href, current, label, children }: { href: string; current: boolean; label: string; children: ReactNode }) {
  return (
    <Link className="nav-item" href={href} aria-current={current ? "page" : undefined}>
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" aria-hidden="true">
        {children}
      </svg>
      {label}
    </Link>
  );
}
