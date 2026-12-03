// The shell: the tinted L-frame (sidebar and top bar) and the white sheet the inventory sits on.
import { useCallback, useEffect, useState } from "react";
import { fetchServers, type Server } from "./api";
import { Mark } from "./Mark";
import { InventoryPage } from "./inventory/InventoryPage";
import { isoDate, summarise } from "./inventory/derive";

export type Load = { state: "loading" } | { state: "error"; message: string; lastGood: string | null } | { state: "ready"; servers: Server[]; at: Date };

export function App() {
  const [load, setLoad] = useState<Load>({ state: "loading" });
  const [menuOpen, setMenuOpen] = useState(false);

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

  const summary = load.state === "ready" ? summarise(load.servers) : null;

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
        <a className="nav-item" href="/" aria-current="page">
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" aria-hidden="true">
            <rect x="2" y="2.5" width="12" height="3" rx="1" />
            <rect x="2" y="6.5" width="12" height="3" rx="1" />
            <rect x="2" y="10.5" width="12" height="3" rx="1" />
          </svg>
          Inventory
        </a>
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
          <b>Inventory</b>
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
        <div className="canvas">
          <InventoryPage load={load} onRefresh={() => refresh()} />
        </div>
      </main>
    </div>
  );
}
