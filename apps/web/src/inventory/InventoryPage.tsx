// The inventory: every server and every certificate the sensors found, each with the scans that prove it.
import { useMemo, useRef, useState } from "react";
import { uploadCbom } from "../api";
import type { Load } from "../App";
import { certificatesFrom, matches, plural, summarise } from "./derive";
import { ServersTable } from "./ServersTable";
import { CertificatesTable } from "./CertificatesTable";

type Tab = "servers" | "certificates";

export function InventoryPage({ load, onRefresh, now = new Date() }: { load: Load; onRefresh: () => void; now?: Date }) {
  const [tab, setTab] = useState<Tab>("servers");
  const [query, setQuery] = useState("");
  const [upload, setUpload] = useState<{ ok: boolean; message: string } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const servers = useMemo(() => (load.state === "ready" ? load.servers : []), [load]);
  const certificates = useMemo(() => certificatesFrom(servers), [servers]);
  const summary = summarise(servers);

  const shownServers = servers.filter((s) =>
    matches([s.id, ...s.keyExchangeGroups.map((f) => f.value), ...s.certificates.map((c) => c.subject)], query),
  );
  const shownCertificates = certificates.filter((c) => matches([c.subject, c.fingerprint, c.signatureAlgorithm, ...c.servers], query));

  async function onFile(file: File | undefined) {
    if (!file) return;
    const result = await uploadCbom(file);
    setUpload(
      result.ok
        ? { ok: true, message: result.status === "imported" ? `${file.name} imported.` : `${file.name} was already imported; nothing changed.` }
        : { ok: false, message: result.message },
    );
    if (fileInput.current) fileInput.current.value = "";
    if (result.ok) onRefresh();
  }

  return (
    <>
      <div className="title-row">
        <div>
          <h1>Inventory</h1>
          <p className="sub">
            {load.state === "ready" && servers.length > 0 ? (
              <>
                <strong>{summary.weakTls} of {plural(summary.servers, "server")} still accept TLS 1.0 or 1.1</strong>
                {summary.disagreements > 0 && `, and the two sensors disagree on ${plural(summary.disagreements, "server")}`}.
              </>
            ) : (
              "Every server and certificate the sensors found, with the scans that prove it."
            )}
          </p>
        </div>
        <div className="actions">
          <input
            ref={fileInput}
            id="cbom-file"
            className="sr-only"
            type="file"
            accept=".json,application/json"
            onChange={(e) => void onFile(e.target.files?.[0])}
          />
          <button className="btn primary" onClick={() => fileInput.current?.click()}>
            Upload CBOM
          </button>
        </div>
      </div>
      {upload && (
        <p className={`upload-note ${upload.ok ? "ok" : "bad"}`} role="status">
          {upload.message}
        </p>
      )}

      <div className="tabs" role="tablist" aria-label="Inventory">
        <button role="tab" aria-selected={tab === "servers"} aria-controls="panel-servers" onClick={() => setTab("servers")}>
          Servers<span className="count">{load.state === "ready" ? servers.length : "–"}</span>
        </button>
        <button role="tab" aria-selected={tab === "certificates"} aria-controls="panel-certificates" onClick={() => setTab("certificates")}>
          Certificates<span className="count">{load.state === "ready" ? certificates.length : "–"}</span>
        </button>
      </div>

      <div className="toolbar">
        <label className="sr-only" htmlFor="search">
          Search {tab}
        </label>
        <input
          id="search"
          className="input"
          type="search"
          placeholder={tab === "servers" ? "Search servers, groups, subjects" : "Search subjects, fingerprints, servers"}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <span className="spacer" />
        {load.state === "ready" && (
          <span className="shown">
            {tab === "servers"
              ? `${shownServers.length} of ${plural(servers.length, "server")}`
              : `${shownCertificates.length} of ${plural(certificates.length, "certificate")}`}
          </span>
        )}
      </div>

      {load.state === "loading" && <Skeleton />}
      {load.state === "error" && (
        <div className="state" role="alert">
          <b>Couldn't load the inventory.</b>
          {load.message}
          {load.lastGood ? `. Last loaded at ${load.lastGood}.` : ". Is the API running (pnpm api)?"}{" "}
          <button className="card-link" onClick={onRefresh}>
            Retry
          </button>
        </div>
      )}
      {load.state === "ready" && servers.length === 0 && (
        <div className="empty">No scans imported yet. Upload a CBOM, or run pnpm seed to load the scans in runs/.</div>
      )}
      {load.state === "ready" && servers.length > 0 && (
        <div id={`panel-${tab}`} role="tabpanel">
          {tab === "servers" ? (
            <ServersTable servers={shownServers} />
          ) : (
            <CertificatesTable certificates={shownCertificates} now={now} />
          )}
          {(tab === "servers" ? shownServers : shownCertificates).length === 0 && <div className="empty">Nothing matches “{query}”.</div>}
        </div>
      )}
    </>
  );
}

// Loading: the final layout with each value as a flat grey bar at its real size, no shimmer
function Skeleton() {
  return (
    <table aria-hidden="true">
      <tbody>
        {[0, 1, 2, 3, 4].map((i) => (
          <tr key={i} className="skeleton-row">
            <td><span className="skeleton" style={{ width: 200 }} /></td>
            <td><span className="skeleton" style={{ width: 142 }} /></td>
            <td><span className="skeleton" style={{ width: 120 }} /></td>
            <td><span className="skeleton" style={{ width: 180 }} /></td>
            <td><span className="skeleton" style={{ width: 90 }} /></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
