// Every certificate the servers present, soonest expiry first.
import { useMemo, useState } from "react";
import type { Load } from "../App";
import { ErrorState, LoadingRows } from "../components";
import { certificatesFrom, daysFrom, expiryWords, matches, plural, subjectName, type CertificateRow } from "../inventory/derive";
import { Link, navigate, paths } from "../router";

export function certificateStatus(c: CertificateRow, now: Date): { label: string; pill: "neg" | "warn" | "pos" } {
  const days = daysFrom(c.notAfter, now);
  if (days < 0) return { label: "Expired", pill: "neg" };
  if (/sha1|md5/i.test(c.signatureAlgorithm)) return { label: "Weak signature", pill: "neg" };
  if (days < 30) return { label: "Expires soon", pill: "warn" };
  if (c.keyType === "RSA" && c.keySize < 3072) return { label: "Short key", pill: "warn" };
  return { label: "OK", pill: "pos" };
}

export function CertificatesPage({ load, onRetry, now = new Date() }: { load: Load; onRetry: () => void; now?: Date }) {
  const [query, setQuery] = useState("");
  const certificates = useMemo(() => certificatesFrom(load.state === "ready" ? load.servers : []), [load]);
  const shown = certificates.filter((c) => matches([c.subject, c.fingerprint, ...c.servers], query));
  const expired = certificates.filter((c) => daysFrom(c.notAfter, now) < 0).length;
  const soon = certificates.filter((c) => daysFrom(c.notAfter, now) >= 0 && daysFrom(c.notAfter, now) < 30).length;

  return (
    <>
      <div className="title-row">
        <div>
          <h1>Certificates</h1>
          <p className="sub">
            {load.state === "ready" && certificates.length > 0 && (
              <strong>
                {expired} expired, {soon} {soon === 1 ? "expires" : "expire"} within 30 days.{" "}
              </strong>
            )}
            Every certificate the servers present, soonest expiry first. One certificate can be used by several servers: replace it once and they're all fixed.
          </p>
        </div>
      </div>
      <div className="toolbar">
        <label className="sr-only" htmlFor="cert-search">
          Search certificates
        </label>
        <input id="cert-search" className="input" type="search" placeholder="Search certificates or servers" value={query} onChange={(e) => setQuery(e.target.value)} />
        <span className="spacer" />
        {load.state === "ready" && <span className="shown">{shown.length === certificates.length ? plural(certificates.length, "certificate") : `${shown.length} of ${certificates.length}`}</span>}
      </div>

      {load.state === "loading" && <LoadingRows widths={[220, 90, 140, 120, 200]} />}
      {load.state === "error" && <ErrorState what="the certificates" message={load.message} onRetry={onRetry} />}
      {load.state === "ready" && certificates.length === 0 && <div className="empty">No certificates yet. Only the TLS probe reports certificates.</div>}
      {load.state === "ready" && certificates.length > 0 && (
        <>
          <div className="table-wrap inv-table">
            <table className="inv rows-link">
              <thead>
                <tr>
                  <th style={{ width: "28%" }}>Certificate</th>
                  <th>Status</th>
                  <th>Expires</th>
                  <th>Key</th>
                  <th>Used by</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((c) => {
                  const status = certificateStatus(c, now);
                  return (
                    <tr key={c.fingerprint} onClick={() => navigate(paths.certificate(c.fingerprint))}>
                      <td>
                        <Link href={paths.certificate(c.fingerprint)} className="row-title" title={c.subject}>
                          {subjectName(c.subject)}
                        </Link>
                      </td>
                      <td>
                        <span className={`pill ${status.pill}`}>{status.label}</span>
                      </td>
                      <td>
                        <span className={daysFrom(c.notAfter, now) < 0 ? "neg" : daysFrom(c.notAfter, now) < 30 ? "warn-ink" : undefined}>{expiryWords(c.notAfter, now)}</span>
                        <span className="sub num">{c.notAfter.slice(0, 10)}</span>
                      </td>
                      <td>
                        {c.keyType} {c.keySize}
                        <span className="sub">{c.signatureAlgorithm}</span>
                      </td>
                      <td>
                        {c.servers.length === 1 ? c.servers[0] : plural(c.servers.length, "server")}
                        {c.servers.length > 1 && <span className="sub truncate">{c.servers.join(", ")}</span>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <ul className="cards">
            {shown.map((c) => {
              const status = certificateStatus(c, now);
              return (
                <li key={c.fingerprint}>
                  <div className="line1">
                    <Link href={paths.certificate(c.fingerprint)} className="row-title">
                      {subjectName(c.subject)}
                    </Link>
                    <span className={`pill ${status.pill}`}>{status.label}</span>
                  </div>
                  <span className="line2">
                    {expiryWords(c.notAfter, now)} · {c.keyType} {c.keySize} · {plural(c.servers.length, "server")}
                  </span>
                </li>
              );
            })}
          </ul>
          {shown.length === 0 && <div className="empty">No certificate matches “{query}”.</div>}
        </>
      )}
    </>
  );
}
