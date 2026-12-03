import { Fragment, useState } from "react";
import type { Server } from "../api";
import { isoDate, reportsBySensor, sensorName, subjectName, tlsCells } from "./derive";
import { StripLegend, TlsStrip } from "./TlsStrip";

const isPq = (group: string) => /MLKEM/i.test(group);
const severityPill = { high: "neg", medium: "warn", low: "" } as const;

export function ServersTable({ servers }: { servers: Server[] }) {
  const [open, setOpen] = useState<string | null>(null);
  const toggle = (id: string) => setOpen((current) => (current === id ? null : id));

  return (
    <>
      <div style={{ margin: "4px 0 12px" }}>
        <StripLegend />
      </div>
      <div className="table-wrap inv-table">
        <table className="inv">
          <thead>
            <tr>
              <th style={{ width: "26%" }}>Server</th>
              <th>TLS versions</th>
              <th>Key exchange</th>
              <th style={{ width: "22%" }}>Certificate</th>
              <th>Seen by</th>
              <th className="n">Findings</th>
            </tr>
          </thead>
          <tbody>
            {servers.map((s) => {
              const high = s.findings.filter((f) => f.severity === "high").length;
              const cert = s.certificates[0];
              const expanded = open === s.id;
              return (
                <Fragment key={s.id}>
                  <tr>
                    <td>
                      <button className="host" aria-expanded={expanded} aria-controls={`evidence-${s.id}`} onClick={() => toggle(s.id)}>
                        {s.id}
                      </button>
                      {s.disagreements.length > 0 && <span className="sub">Sensors disagree</span>}
                    </td>
                    <td>
                      <TlsStrip cells={tlsCells(s)} />
                    </td>
                    <td>
                      {s.keyExchangeGroups.length ? (
                        <span className="groups">
                          {s.keyExchangeGroups.map((g) => (
                            <span key={g.value} className={isPq(g.value) ? "pq" : undefined}>
                              {g.value}
                            </span>
                          ))}
                        </span>
                      ) : (
                        <span className="nil">—</span>
                      )}
                    </td>
                    <td>
                      {cert ? (
                        <>
                          <span className="truncate" style={{ display: "block" }} title={cert.subject}>
                            {subjectName(cert.subject)}
                          </span>
                          <span className="sub">
                            {cert.keyType} {cert.keySize} · {cert.signatureAlgorithm}
                            {s.certificates.length > 1 && ` · +${s.certificates.length - 1} more`}
                          </span>
                        </>
                      ) : (
                        <>
                          <span className="nil">—</span>
                          <span className="sub">Not seen by the probe</span>
                        </>
                      )}
                    </td>
                    <td>
                      <span className="sensors">
                        {s.reports.map((r) => (
                          <span key={`${r.sensor}-${r.sourceId}`}>
                            {sensorName(r.sensor)} <time dateTime={r.scannedAt}>{isoDate(r.scannedAt)}</time>
                          </span>
                        ))}
                      </span>
                    </td>
                    <td className="n">
                      {s.findings.length === 0 ? (
                        "0"
                      ) : (
                        <>
                          <span className={high ? "count-high" : undefined}>{s.findings.length}</span>
                          <span className="sub">{high ? `${high} high` : "none high"}</span>
                        </>
                      )}
                    </td>
                  </tr>
                  {expanded && (
                    <tr className="evidence" id={`evidence-${s.id}`}>
                      <td colSpan={6}>
                        <Evidence server={s} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* phone: two-line rows, nothing dropped, the details one tap away */}
      <ul className="cards">
        {servers.map((s) => (
          <li key={s.id}>
            <div className="line1">
              <button className="host" aria-expanded={open === s.id} onClick={() => toggle(s.id)}>
                {s.id}
              </button>
              <span className={s.findings.some((f) => f.severity === "high") ? "count-high" : undefined}>
                {s.findings.length} {s.findings.length === 1 ? "finding" : "findings"}
              </span>
            </div>
            <TlsStrip cells={tlsCells(s)} />
            <span className="line2">
              {[s.keyExchangeGroups.map((g) => g.value).join(", ") || "No key exchange seen", s.reports.map((r) => sensorName(r.sensor)).join(" and ")].join(" · ")}
            </span>
            {open === s.id && (
              <div className="evidence">
                <Evidence server={s} />
              </div>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}

// What each sensor saw, side by side, and what the policy engine concluded from it
export function Evidence({ server }: { server: Server }) {
  const reports = reportsBySensor(server);
  const tls = server.disagreements.find((d) => d.field === "tlsVersions");
  return (
    <div className="evidence-grid">
      <div>
        <h3>What each sensor saw</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Sensor</th>
                <th>Scanned</th>
                <th>TLS versions</th>
                <th>Key exchange</th>
                <th className="n">Cipher suites</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={`${r.sensor}-${r.scannedAt}`}>
                  <td>{sensorName(r.sensor)}</td>
                  <td className="num">{isoDate(r.scannedAt)}</td>
                  <td>{r.tlsVersions.map((v) => v.replace("TLSv", "")).join(", ") || <span className="nil">—</span>}</td>
                  <td>{r.keyExchangeGroups.join(", ") || <span className="nil">—</span>}</td>
                  <td className="n">{r.cipherSuites}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {tls && (
          <p className="note">
            <b>The sensors disagree.</b> {Object.entries(tls.bySensor).map(([sensor, v]) => `${sensorName(sensor)} saw ${v.map((x) => x.replace("TLSv", "")).join(", ")}`).join("; ")}. The
            inventory keeps both and counts every version either one saw.
          </p>
        )}
        {server.chainTrusted === false && <p className="note">The TLS probe could not verify this certificate chain.</p>}
      </div>
      <div>
        <h3>Findings</h3>
        {server.findings.length === 0 ? (
          <p className="note">None: every rule passed.</p>
        ) : (
          <ul className="finding-list">
            {server.findings.map((f) => (
              <li key={`${f.rule}-${f.title}`}>
                <span className={`pill ${severityPill[f.severity]}`}>{f.severity}</span>
                <span>{f.title}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
