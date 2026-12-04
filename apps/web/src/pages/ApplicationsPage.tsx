// Each application (a named group of servers) with one verdict: is it ready, and why.
import { useApi, type Application } from "../api";
import { ErrorState, LoadingRows } from "../components";
import { Link, paths } from "../router";
import { GRADE_PILL, GRADE_WORDS, applicationsSentence, scoreReason } from "./derive";

export function ApplicationsPage() {
  const [loaded, retry] = useApi<{ applications: Application[] }>("/api/applications");
  const apps = loaded.state === "ready" ? loaded.data.applications : [];

  return (
    <>
      <div className="title-row">
        <div>
          <h1>Applications</h1>
          <p className="sub">
            {loaded.state === "ready" && <strong>{applicationsSentence(apps)} </strong>}
            An application is a group of servers that work together, like a shop's website and its API. It is only as ready as its weakest server. A person chooses which servers belong together: the scanners can't know that.
          </p>
        </div>
      </div>

      {loaded.state === "ready" && apps.length > 0 && (
        <details className="how">
          <summary>How readiness is scored</summary>
          <p>
            Every server starts at <b>100</b>. It loses <b>25 points</b> for each problem to fix now and <b>10 points</b> for each problem to plan for, never
            going below 0. An application takes the score of its <b>weakest server</b>.
          </p>
          <p>
            <b>90 to 100</b> <span className={`pill ${GRADE_PILL.ready}`}>{GRADE_WORDS.ready}</span> · <b>60 to 89</b>{" "}
            <span className={`pill ${GRADE_PILL["at-risk"]}`}>{GRADE_WORDS["at-risk"]}</span> · <b>Below 60</b>{" "}
            <span className={`pill ${GRADE_PILL["not-ready"]}`}>{GRADE_WORDS["not-ready"]}</span>. One problem to fix now gives 75; two give 50.
          </p>
        </details>
      )}

      {loaded.state === "loading" && <LoadingRows widths={[220, 120, 260, 80]} />}
      {loaded.state === "error" && <ErrorState what="the applications" message={loaded.message} onRetry={retry} />}
      {loaded.state === "ready" && apps.length === 0 && <div className="empty">No applications yet. Run pnpm seed for three examples.</div>}
      {loaded.state === "ready" && apps.length > 0 && (
        <div className="app-list">
          {apps.map((a) => {
            const why = scoreReason(a);
            return (
              <Link key={a.id} className="app-card card" href={paths.application(a.id)}>
                <span className="app-name">
                  <b>{a.name}</b>
                  <span className="sub">
                    {a.endpointIds.length === 1 ? "1 server" : `${a.endpointIds.length} servers`}
                    {a.description ? `. What ${a.endpointIds.length === 1 ? "it is" : "they are"}: ${a.description}` : ""}
                  </span>
                </span>
                <span className="app-verdict">
                  <span className={`pill big ${GRADE_PILL[a.readiness.grade]}`}>{GRADE_WORDS[a.readiness.grade]}</span>
                  <span className="score num">
                    {a.readiness.score}
                    <small> / 100</small>
                  </span>
                </span>
                <span className="meter" aria-hidden="true">
                  <span style={{ width: `${a.readiness.score}%` }} className={`meter-fill ${a.readiness.grade}`} />
                </span>
                <span className="app-why">
                  {why.who}
                  <span className="sum">{why.sum}</span>
                </span>
              </Link>
            );
          })}
        </div>
      )}
    </>
  );
}
