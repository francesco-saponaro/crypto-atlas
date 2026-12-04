// Small pieces shared by the pages.
import type { Evidence, Finding, Server } from "./api";
import { isoDate, sensorName, tlsSummary } from "./inventory/derive";
import { Link, paths } from "./router";
import { SEVERITY, verdict, type ProblemGroup } from "./words";

export function SeverityPill({ severity }: { severity: Finding["severity"] }) {
  return <span className={`pill ${SEVERITY[severity].pill}`}>{SEVERITY[severity].label}</span>;
}

export function VerdictPill({ findings }: { findings: Finding[] }) {
  const v = verdict(findings);
  return <span className={`pill ${v.pill}`}>{v.label}</span>;
}

// "TLS 1.0 · 1.1 · 1.2": outdated versions in red, versions only one scanner saw marked with *
export function TlsVersions({ server }: { server: Server }) {
  const tls = tlsSummary(server);
  if (tls.accepted.length === 0) return <span className="nil">None seen</span>;
  return (
    <span className="versions">
      {tls.accepted.map((v) => {
        const outdated = tls.outdated.includes(v);
        const disputed = tls.disputed.some((d) => d.version === v);
        return (
          <span
            key={v}
            className={`version${outdated ? " outdated" : ""}`}
            title={`TLS ${v}${outdated ? ": outdated" : ""}${disputed ? ", seen by only one scanner" : ""}`}
          >
            TLS {v}
            {disputed && <sup aria-label="seen by only one scanner">*</sup>}
          </span>
        );
      })}
    </span>
  );
}

// "TLS probe 2026-11-30, Nmap 2026-12-01": who saw it, and when
export function SeenBy({ evidence }: { evidence: Evidence[] }) {
  const latest = new Map<string, string>();
  for (const e of evidence) if ((latest.get(e.sensor) ?? "") < e.scannedAt) latest.set(e.sensor, e.scannedAt);
  return (
    <span className="sensors">
      {[...latest].map(([sensor, at]) => (
        <span key={sensor}>
          {sensorName(sensor)} <time dateTime={at}>{isoDate(at)}</time>
        </span>
      ))}
    </span>
  );
}

// One kind of problem: what it is, why it matters, what to do, and where it is
export function ProblemCard({
  group,
  showServers = true,
  certificateNames = {},
}: {
  group: ProblemGroup;
  showServers?: boolean;
  certificateNames?: Record<string, string>; // fingerprint -> name, so a link reads "*.badssl.com", not a hash
}) {
  return (
    <article className={`problem card ${group.severity}`}>
      <header>
        <SeverityPill severity={group.severity} />
        <h3>{group.title}</h3>
        {showServers && <span className="problem-count">{group.servers.length === 1 ? "1 server" : `${group.servers.length} servers`}</span>}
      </header>
      <dl>
        <dt>Why it matters</dt>
        <dd>{group.why}</dd>
        <dt>What to do</dt>
        <dd>{group.todo}</dd>
        {showServers && (
          <>
            <dt>Where</dt>
            <dd className="chips">
              {group.servers.map((id) => (
                <Link key={id} className="chip" href={paths.server(id)}>
                  {id}
                </Link>
              ))}
            </dd>
          </>
        )}
        {group.certificates.length > 0 && (
          <>
            <dt>{group.certificates.length === 1 ? "Certificate" : "Certificates"}</dt>
            <dd className="chips">
              {group.certificates.map((fp) => (
                <Link key={fp} className="chip" href={paths.certificate(fp)}>
                  {certificateNames[fp] ?? `${fp.slice(0, 12)}…`}
                </Link>
              ))}
            </dd>
          </>
        )}
      </dl>
    </article>
  );
}

export function ErrorState({ what, message, onRetry }: { what: string; message: string; onRetry: () => void }) {
  return (
    <div className="state" role="alert">
      <b>Couldn't load {what}.</b>
      {message}. Is the API running (pnpm api)?{" "}
      <button className="card-link" onClick={onRetry}>
        Retry
      </button>
    </div>
  );
}

// Loading: the final layout's rows as flat grey bars at their real size, no shimmer
export function LoadingRows({ widths }: { widths: number[] }) {
  return (
    <table aria-hidden="true">
      <tbody>
        {[0, 1, 2, 3, 4].map((i) => (
          <tr key={i} className="skeleton-row">
            {widths.map((w, j) => (
              <td key={j}>
                <span className="skeleton" style={{ width: w }} />
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
