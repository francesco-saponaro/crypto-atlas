import { useState } from "react";
import { daysFrom, expiryWords, isoDate, sensorName, subjectName, type CertificateRow } from "./derive";

export function CertificatesTable({ certificates, now }: { certificates: CertificateRow[]; now: Date }) {
  const [copied, setCopied] = useState<string | null>(null);
  const copy = (fingerprint: string) => {
    void navigator.clipboard?.writeText(fingerprint).then(() => setCopied(fingerprint));
  };

  return (
    <>
      <div className="table-wrap inv-table">
        <table className="inv">
          <thead>
            <tr>
              <th style={{ width: "26%" }}>Subject</th>
              <th>Fingerprint (SHA-256)</th>
              <th>Key and signature</th>
              <th className="n">Expires</th>
              <th>Presented by</th>
              <th>Seen by</th>
            </tr>
          </thead>
          <tbody>
            {certificates.map((c) => {
              const expired = daysFrom(c.notAfter, now) < 0;
              return (
                <tr key={c.fingerprint}>
                  <td>
                    <span className="truncate" style={{ display: "block", fontWeight: 500 }} title={c.subject}>
                      {subjectName(c.subject)}
                    </span>
                    {c.findings > 0 && <span className="sub">{c.findings === 1 ? "1 finding" : `${c.findings} findings`}</span>}
                  </td>
                  <td>
                    <span className="fp" title={c.fingerprint}>
                      {c.fingerprint.slice(0, 8)}…
                    </span>
                    <button className="copy" onClick={() => copy(c.fingerprint)} aria-label={`Copy the fingerprint of ${c.subject}`}>
                      {copied === c.fingerprint ? "Copied" : "Copy"}
                    </button>
                  </td>
                  <td>
                    {c.keyType} {c.keySize}
                    <span className={`sub${/sha1|md5/i.test(c.signatureAlgorithm) ? " neg" : ""}`}>{c.signatureAlgorithm}</span>
                  </td>
                  <td className="n">
                    {isoDate(c.notAfter)}
                    <span className={`sub${expired ? " neg" : ""}`}>{expiryWords(c.notAfter, now)}</span>
                  </td>
                  <td>
                    {c.servers[0]}
                    {c.servers.length > 1 && <span className="sub">and {c.servers.length - 1} more</span>}
                  </td>
                  <td>
                    {c.sensors.map(sensorName).join(", ")}
                    <span className="sub">{isoDate(c.lastSeen)}</span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <ul className="cards">
        {certificates.map((c) => (
          <li key={c.fingerprint}>
            <div className="line1">
              <b style={{ fontWeight: 500 }}>{subjectName(c.subject)}</b>
              <span className={daysFrom(c.notAfter, now) < 0 ? "neg" : undefined}>{expiryWords(c.notAfter, now)}</span>
            </div>
            <span className="line2">
              <span className="fp">{c.fingerprint.slice(0, 8)}…</span> · {c.keyType} {c.keySize} · {c.servers.join(", ")}
            </span>
          </li>
        ))}
      </ul>
    </>
  );
}
