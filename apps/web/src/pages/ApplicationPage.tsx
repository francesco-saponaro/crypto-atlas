// One application: its verdict, how it was worked out, its servers weakest first, and its problems.
import { useEffect } from "react";
import { useApi, type Application } from "../api";
import { ErrorState, ProblemCard } from "../components";
import { Link, paths } from "../router";
import { countWords, groupProblems } from "../words";
import { GRADE_PILL, GRADE_WORDS, scoreReason } from "./derive";

export function ApplicationPage({ id, onTitle }: { id: string; onTitle: (title: string) => void }) {
  const [loaded, retry] = useApi<Application>(`/api/applications/${encodeURIComponent(id)}`);
  const app = loaded.state === "ready" ? loaded.data : null;
  useEffect(() => {
    if (app) onTitle(app.name);
  }, [app, onTitle]);

  if (loaded.state === "loading") return <p className="state">Loading the application…</p>;
  if (loaded.state === "error") {
    return loaded.message.endsWith("404") ? (
      <div className="state">
        <h1>Application not found</h1>
        <p>
          It may have been removed. <Link href={paths.applications()}>See all applications</Link>.
        </p>
      </div>
    ) : (
      <ErrorState what="the application" message={loaded.message} onRetry={retry} />
    );
  }
  if (!app) return null;
  const r = app.readiness;
  const why = scoreReason(app);
  const servers = [...r.servers].sort((a, b) => a.score - b.score || a.endpointId.localeCompare(b.endpointId));

  return (
    <>
      <div className="title-row">
        <div>
          <h1>{app.name}</h1>
          <p className="sub">{app.description ? `What these servers are: ${app.description}.` : "A group of servers that work together."}</p>
        </div>
      </div>

      <div className="verdict-panel">
        <div className="verdict-main">
          <span className={`pill big ${GRADE_PILL[r.grade]}`}>{GRADE_WORDS[r.grade]}</span>
          <span className="score num">
            {r.score}
            <small> / 100</small>
          </span>
        </div>
        <div className="verdict-why">
          <h2>Why this score</h2>
          <p>
            An application is only as ready as its weakest server. <b>{why.who}</b>
          </p>
          <p className="sum">{why.sum}</p>
          <p className="muted">Each server starts at 100 and loses 25 for each problem to fix now and 10 for each one to plan for. 90 or more is ready.</p>
        </div>
      </div>

      <section aria-labelledby="app-servers-heading">
        <h2 id="app-servers-heading">Its servers, weakest first</h2>
        <div className="table-wrap">
          <table className="inv">
            <thead>
              <tr>
                <th>Server</th>
                <th className="n">Score</th>
                <th>Problems</th>
              </tr>
            </thead>
            <tbody>
              {servers.map((s) => (
                <tr key={s.endpointId}>
                  <td>
                    <Link href={paths.server(s.endpointId)}>{s.endpointId}</Link>
                    {s.endpointId === r.weakestEndpoint && <span className="sub">Sets the application's score</span>}
                  </td>
                  <td className="n">
                    <b style={{ fontWeight: 500 }}>{s.score}</b>
                    <small className="muted"> / 100</small>
                  </td>
                  <td>{s.scanned ? countWords(s.findings) : <span className="neg">Never scanned: counts as 0</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="app-problems-heading">
        <h2 id="app-problems-heading">Its problems, and what to do</h2>
        {r.findings.length === 0 ? (
          <p className="note">None. Every server passes every check.</p>
        ) : (
          <div className="problem-list">
            {groupProblems(r.findings).map((g) => (
              <ProblemCard key={g.key} group={g} />
            ))}
          </div>
        )}
      </section>
    </>
  );
}
