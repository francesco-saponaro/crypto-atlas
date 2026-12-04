// The home page: every server the scanners found, one line each, answering "is it OK?"
import { useMemo, useRef, useState } from "react";
import { uploadCbom, type Server } from "../api";
import type { Load } from "../App";
import { ErrorState, LoadingRows, TlsVersions, VerdictPill } from "../components";
import { daysFrom, expiryWords, isoDate, leafCertificate, matches, plural, quantumSafe, scannedBy, sensorName, subjectName, tlsSummary } from "../inventory/derive";
import { Link, navigate, paths } from "../router";
import { countBySeverity, countWords, verdict } from "../words";

export function serversSentence(servers: Server[]): string {
  const unsafe = servers.filter((s) => verdict(s.findings).label === "Unsafe").length;
  const safeFromQuantum = servers.filter(quantumSafe).length;
  return `${unsafe} of ${plural(servers.length, "server")} ${unsafe === 1 ? "has" : "have"} a problem to fix now. ${
    safeFromQuantum === 0 ? "None is" : `Only ${safeFromQuantum} ${safeFromQuantum === 1 ? "is" : "are"}`
  } protected against future quantum computers.`;
}

export function ServersPage({ load, onRefresh, now = new Date() }: { load: Load; onRefresh: () => void; now?: Date }) {
  const [query, setQuery] = useState("");
  const [upload, setUpload] = useState<{ ok: boolean; message: string } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const servers = useMemo(() => (load.state === "ready" ? load.servers : []), [load]);
  // Worst first: unsafe servers at the top, then by how many problems
  const sorted = useMemo(
    () =>
      [...servers].sort((a, b) => {
        const ca = countBySeverity(a.findings);
        const cb = countBySeverity(b.findings);
        return cb.high - ca.high || cb.medium - ca.medium || a.id.localeCompare(b.id);
      }),
    [servers],
  );
  // Scanners that ran but have nothing for some servers: said once above the table, not left as a silent gap
  const gaps = useMemo(() => {
    const bySensor = new Map<string, { sensor: string; lastScan: string; servers: string[]; others: string }>();
    for (const s of servers)
      for (const m of scannedBy(s, servers).missing) {
        const others = `${scannedBy(s, servers).words.replace(" only", "")}'s`; // the scanner(s) that do have results
        const g = bySensor.get(m.sensor) ?? { sensor: m.sensor, lastScan: m.lastScan, servers: [], others };
        g.servers.push(s.id);
        bySensor.set(m.sensor, g);
      }
    return [...bySensor.values()];
  }, [servers]);
  const shown = sorted.filter((s) => matches([s.id, ...s.certificates.map((c) => c.subject)], query));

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
          <h1>Servers</h1>
          <p className="sub">
            {load.state === "ready" && servers.length > 0 ? <strong>{serversSentence(servers)}</strong> : null} Every server the
            scanners checked, worst first. Click one to see its problems and what to do.
          </p>
        </div>
        <div className="actions">
          <input ref={fileInput} id="cbom-file" className="sr-only" type="file" accept=".json,application/json" onChange={(e) => void onFile(e.target.files?.[0])} />
          <button className="btn primary" onClick={() => fileInput.current?.click()}>
            Upload a scan
          </button>
        </div>
      </div>
      {upload && (
        <p className={`upload-note ${upload.ok ? "ok" : "bad"}`} role="status">
          {upload.message}
        </p>
      )}

      <div className="toolbar">
        <label className="sr-only" htmlFor="search">
          Search servers
        </label>
        <input id="search" className="input" type="search" placeholder="Search servers" value={query} onChange={(e) => setQuery(e.target.value)} />
        <span className="spacer" />
        {load.state === "ready" && <span className="shown">{shown.length === servers.length ? plural(servers.length, "server") : `${shown.length} of ${servers.length}`}</span>}
      </div>

      {load.state === "loading" && <LoadingRows widths={[220, 160, 120, 60, 180]} />}
      {load.state === "error" && <ErrorState what="the servers" message={load.message} onRetry={onRefresh} />}
      {load.state === "ready" && servers.length === 0 && <div className="empty">No scans yet. Upload a scan, or run pnpm seed to load the scans in runs/.</div>}
      {load.state === "ready" && servers.length > 0 && (
        <>
          {gaps.map((g) => (
            <p key={g.sensor} className="callout">
              <b>
                {sensorName(g.sensor)} has no TLS results for {plural(g.servers.length, "server")}
              </b>{" "}
              ({g.servers.join(", ")}) from its scan on {isoDate(g.lastScan)}, so for {g.servers.length === 1 ? "that server" : "those servers"} only the{" "}
              {g.others} results are used. Open a server to see more.
            </p>
          ))}
          <div className="table-wrap inv-table">
            <table className="inv rows-link">
              <thead>
                <tr>
                  <th style={{ width: "28%" }}>Server</th>
                  <th>Status</th>
                  <th>TLS versions accepted</th>
                  <th>Quantum-safe</th>
                  <th>Certificate</th>
                  <th>Scanned by</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((s) => {
                  const cert = leafCertificate(s);
                  const days = cert ? daysFrom(cert.notAfter, now) : null;
                  const tls = tlsSummary(s);
                  const by = scannedBy(s, servers);
                  return (
                    <tr key={s.id} onClick={() => navigate(paths.server(s.id))}>
                      <td>
                        <Link href={paths.server(s.id)} className="row-title">
                          {s.id}
                        </Link>
                      </td>
                      <td>
                        <VerdictPill findings={s.findings} />
                        <span className="sub">{countWords(countBySeverity(s.findings))}</span>
                      </td>
                      <td>
                        <TlsVersions server={s} />
                        <span className="sub">
                          {tls.outdated.length > 0
                            ? `${tls.outdated.map((v) => `TLS ${v}`).join(" and ")} ${tls.outdated.length === 1 ? "is" : "are"} outdated`
                            : "All current"}
                          {tls.disputed.length > 0 && " · * one scanner only"}
                        </span>
                      </td>
                      <td>{quantumSafe(s) ? <span className="yes">Yes</span> : <span className="no">No</span>}</td>
                      <td>
                        {cert ? (
                          <>
                            <span className={days !== null && days < 30 ? (days < 0 ? "neg" : "warn-ink") : undefined}>{expiryWords(cert.notAfter, now)}</span>
                            <span className="sub truncate">{subjectName(cert.subject)}</span>
                          </>
                        ) : (
                          <span className="nil">Not seen</span>
                        )}
                      </td>
                      <td>
                        <span className={by.missing.length ? "warn-ink" : undefined}>{by.words}</span>
                        {by.missing.map((m) => (
                          <span key={m.sensor} className="sub">
                            {sensorName(m.sensor)} found no TLS here
                          </span>
                        ))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <ul className="cards">
            {shown.map((s) => (
              <li key={s.id}>
                <div className="line1">
                  <Link href={paths.server(s.id)} className="row-title">
                    {s.id}
                  </Link>
                  <VerdictPill findings={s.findings} />
                </div>
                <span className="line2">
                  {countWords(countBySeverity(s.findings))} · TLS {tlsSummary(s).accepted.join(", ") || "none"} · {quantumSafe(s) ? "quantum-safe" : "not quantum-safe"}
                </span>
              </li>
            ))}
          </ul>
          {shown.length === 0 && <div className="empty">No server matches “{query}”.</div>}
        </>
      )}
    </>
  );
}
