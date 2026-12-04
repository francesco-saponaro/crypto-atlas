// One server: is it OK, what's wrong and what to do, what it uses, and what each scanner saw.
import { useEffect } from "react";
import type { Load } from "../App";
import { ErrorState, ProblemCard, TlsVersions, VerdictPill } from "../components";
import {
  disagreementSentence,
  expiryWords,
  isPostQuantum,
  isoDate,
  quantumSafe,
  reportsBySensor,
  scannedBy,
  sensorName,
  subjectName,
  tlsSummary,
} from "../inventory/derive";
import { Link, paths } from "../router";
import { countBySeverity, countWords, serverProblems, verdict } from "../words";

// "Expires in 720 days, on 2028-11-24." / "Expired 3 days ago, on …"
function expiresSentence(iso: string, now: Date): string {
  const words = expiryWords(iso, now);
  const when = words.startsWith("In ") ? `Expires ${words.toLowerCase()}` : words;
  return `${when}, on ${isoDate(iso)}.`;
}

export function ServerPage({
  load,
  id,
  onTitle,
  onRetry,
  now = new Date(),
}: {
  load: Load;
  id: string;
  onTitle: (title: string) => void;
  onRetry: () => void;
  now?: Date;
}) {
  const server = load.state === "ready" ? load.servers.find((s) => s.id === id) : undefined;
  useEffect(() => {
    if (server) onTitle(server.id);
  }, [server, onTitle]);

  if (load.state === "loading") return <p className="state">Loading the server…</p>;
  if (load.state === "error") return <ErrorState what="the server" message={load.message} onRetry={onRetry} />;
  if (!server) {
    return (
      <div className="state">
        <h1>Server not found</h1>
        <p>
          No scan has reported {id}. <Link href={paths.servers()}>See all servers</Link>.
        </p>
      </div>
    );
  }

  const v = verdict(server.findings);
  const problems = serverProblems(server);
  const tls = tlsSummary(server);
  const disagreement = disagreementSentence(server);
  const by = scannedBy(server, load.servers);
  const headline =
    v.label === "Unsafe"
      ? "This server has problems that can be attacked today."
      : v.label === "Needs work"
        ? "Nothing can be attacked today, but some things need planning."
        : "This server passes every check.";

  return (
    <>
      <div className="title-row">
        <div style={{ minWidth: 0 }}>
          <h1 className="truncate">{server.id}</h1>
          <p className="sub">
            <strong>{headline}</strong> {countWords(countBySeverity(server.findings))}.
          </p>
        </div>
        <VerdictPill findings={server.findings} />
      </div>

      <section aria-labelledby="problems-heading">
        <h2 id="problems-heading">Problems, and what to do</h2>
        {problems.length === 0 ? (
          <p className="note">None. Every rule passes.</p>
        ) : (
          <div className="problem-list">
            {problems.map((g) => (
              <ProblemCard key={g.key} group={g} showServers={false} certificateNames={Object.fromEntries(server.certificates.map((c) => [c.fingerprint, subjectName(c.subject)]))} />
            ))}
          </div>
        )}
      </section>

      <section aria-labelledby="uses-heading">
        <h2 id="uses-heading">What it uses</h2>
        <dl className="facts-grid">
          <div>
            <dt>TLS versions accepted</dt>
            <dd>
              <TlsVersions server={server} />
              <span className="sub">
                {tls.outdated.length
                  ? `TLS ${tls.outdated.join(" and ")} ${tls.outdated.length === 1 ? "is" : "are"} outdated (in red): attackers can break ${tls.outdated.length === 1 ? "it" : "them"}, so ${tls.outdated.length === 1 ? "it" : "they"} should be switched off.`
                  : "All current: none of them is outdated."}
                {tls.disputed.length > 0 && " * Only one of the two scanners saw this version (see below)."}
              </span>
            </dd>
          </div>
          <div>
            <dt>Key exchange</dt>
            <dd>
              {server.keyExchangeGroups.length ? (
                server.keyExchangeGroups.map((g) => (
                  <span key={g.value} className={isPostQuantum(g.value) ? "pq" : undefined} style={{ display: "block" }}>
                    {g.value}
                    {isPostQuantum(g.value) ? " (post-quantum)" : ""}
                  </span>
                ))
              ) : (
                <span className="nil">None seen</span>
              )}
              <span className="sub">{quantumSafe(server) ? "Protected against future quantum computers." : "Not protected against future quantum computers."}</span>
            </dd>
          </div>
          <div>
            <dt>Certificate</dt>
            <dd>
              {server.certificates[0] ? (
                <>
                  <Link href={paths.certificate(server.certificates[0].fingerprint)}>{subjectName(server.certificates[0].subject)}</Link>
                  <span className="sub">
                    {server.certificates[0].keyType} key, {server.certificates[0].keySize} bits
                    <br />
                    {expiresSentence(server.certificates[0].notAfter, now)}
                  </span>
                </>
              ) : (
                <>
                  <span className="nil">Not seen</span>
                  <span className="sub">Only the TLS probe reports certificates.</span>
                </>
              )}
            </dd>
          </div>
        </dl>
      </section>

      <section aria-labelledby="scanners-heading">
        <h2 id="scanners-heading">What each scanner saw</h2>
        <p className="note">
          Two different tools check every server: the TLS probe (written for Crypto Atlas) and Nmap (a well-known network scanner). Each one asks the server
          which TLS versions and key exchanges it accepts. Here is what each one reported.
        </p>
        {by.missing.map((m) => (
          <p key={m.sensor} className="callout">
            <b>Only the {by.words.replace(" only", "")} has results for this server.</b> {sensorName(m.sensor)} scanned on {isoDate(m.lastScan)} but has no TLS
            results for it, so there is nothing to compare. This usually means its TLS check could not finish on that run. Running{" "}
            {sensorName(m.sensor)} again on this server normally fills the gap.
          </p>
        ))}
        {disagreement ? (
          <p className="callout">
            <b>The two scanners gave different answers.</b> {disagreement} A scanner can miss a version but can't make one up, so Crypto Atlas trusts the one
            that found it and counts {tls.disputed.length === 1 ? "it" : "them"} as accepted. That's what the * next to a version means.
          </p>
        ) : (
          server.reports.length > 1 && <p className="callout agree">The two scanners agree.</p>
        )}
        <div className="table-wrap">
          <table className="inv">
            <thead>
              <tr>
                <th>Scanner</th>
                <th>Scanned on</th>
                <th>TLS versions it saw</th>
                <th>Key exchange it saw</th>
              </tr>
            </thead>
            <tbody>
              {reportsBySensor(server).map((r) => (
                <tr key={`${r.sensor}-${r.scannedAt}`}>
                  <td>{sensorName(r.sensor)}</td>
                  <td className="num">{isoDate(r.scannedAt)}</td>
                  <td>{r.tlsVersions.map((t) => t.replace("TLSv", "")).join(", ") || <span className="nil">None</span>}</td>
                  <td>{r.keyExchangeGroups.join(", ") || <span className="nil">None</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
