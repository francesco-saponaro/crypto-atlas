// One certificate: what it is, which servers present it, and what's wrong with it.
import { useEffect, useState } from "react";
import type { Load } from "../App";
import { ErrorState, SeenBy, SeverityPill, TlsVersions, VerdictPill } from "../components";
import { daysFrom, expiryWords, isoDate, sensorName, subjectName } from "../inventory/derive";
import { Link, paths } from "../router";
import { certificateDetail } from "./derive";

export function CertificatePage({
  load,
  fingerprint,
  onTitle,
  onRetry,
  now = new Date(),
}: {
  load: Load;
  fingerprint: string;
  onTitle: (title: string) => void;
  onRetry: () => void;
  now?: Date;
}) {
  const [copied, setCopied] = useState(false);
  const cert = load.state === "ready" ? certificateDetail(load.servers, fingerprint) : null;
  const name = cert ? subjectName(cert.subject) : null;
  useEffect(() => {
    if (name) onTitle(name);
  }, [name, onTitle]);

  if (load.state === "loading") return <p className="state">Loading the certificate…</p>;
  if (load.state === "error") return <ErrorState what="the certificate" message={load.message} onRetry={onRetry} />;
  if (!cert) {
    return (
      <div className="state">
        <h1>Certificate not found</h1>
        <p>
          No server in the latest scans presents this certificate. <Link href={paths.certificates()}>See all certificates</Link>.
        </p>
      </div>
    );
  }

  const days = daysFrom(cert.notAfter, now);
  const status = days < 0 ? { pill: "neg", words: "Expired" } : days < 30 ? { pill: "warn", words: "Expires soon" } : { pill: "pos", words: "Valid" };

  return (
    <>
      <div className="title-row">
        <div style={{ minWidth: 0 }}>
          <h1 className="truncate">{name}</h1>
          <p className="sub">
            {cert.keyType} {cert.keySize} key, signed with {cert.signatureAlgorithm}. Presented by {cert.servers.length === 1 ? "1 server" : `${cert.servers.length} servers`}.
          </p>
        </div>
        <span className={`pill ${status.pill}`}>{status.words}</span>
      </div>

      <div className="detail-grid">
        <div className="detail-main">
          <section aria-labelledby="servers-heading">
            <h2 id="servers-heading">Servers that use it</h2>
            <p className="note">Replace this certificate once and every server here is fixed.</p>
            <div className="table-wrap">
              <table className="inv">
                <thead>
                  <tr>
                    <th>Server</th>
                    <th>Status</th>
                    <th>TLS versions accepted</th>
                  </tr>
                </thead>
                <tbody>
                  {cert.servers.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <Link href={paths.server(s.id)}>{s.id}</Link>
                      </td>
                      <td>
                        <VerdictPill findings={s.findings} />
                      </td>
                      <td>
                        <TlsVersions server={s} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section aria-labelledby="cert-findings-heading">
            <h2 id="cert-findings-heading">Problems with this certificate</h2>
            {cert.findings.length === 0 ? (
              <p className="note">None. It passes the signature, key size and expiry checks.</p>
            ) : (
              <ul className="finding-list">
                {cert.findings.map((f) => (
                  <li key={`${f.endpointId}-${f.rule}`}>
                    <SeverityPill severity={f.severity} />
                    <span>
                      {f.title} <span className="muted">on {f.endpointId}</span>
                      <span className="sub wrap">{f.detail}</span>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>

        <aside className="card facts" aria-labelledby="facts-heading">
          <h2 id="facts-heading">Details</h2>
          <dl>
            <dt>Subject</dt>
            <dd className="wrap">{cert.subject.replace(/\n/g, ", ")}</dd>
            <dt>Fingerprint (SHA-256)</dt>
            <dd>
              <span className="fp fp-full">{cert.fingerprint}</span>
              <button
                className="copy"
                onClick={() => void navigator.clipboard?.writeText(cert.fingerprint).then(() => setCopied(true))}
                aria-label="Copy the fingerprint"
              >
                {copied ? "Copied" : "Copy"}
              </button>
            </dd>
            <dt>Key</dt>
            <dd>
              {cert.keyType} {cert.keySize} bits
            </dd>
            <dt>Signature</dt>
            <dd className={/sha1|md5/i.test(cert.signatureAlgorithm) ? "neg" : undefined}>{cert.signatureAlgorithm}</dd>
            <dt>Valid until</dt>
            <dd className={days < 0 ? "neg" : undefined}>
              <span className="num">{isoDate(cert.notAfter)}</span> · {expiryWords(cert.notAfter, now)}
            </dd>
            <dt>Seen by</dt>
            <dd>
              <SeenBy evidence={cert.servers.flatMap((s) => s.certificates.filter((c) => c.fingerprint === cert.fingerprint).flatMap((c) => c.seenBy))} />
            </dd>
          </dl>
          <p className="note">
            Only the {cert.sensors.map(sensorName).join(" and ")} reports certificates: Nmap's TLS scan doesn't say which certificate a server shows.
          </p>
        </aside>
      </div>
    </>
  );
}
