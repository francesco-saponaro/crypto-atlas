// Every problem, grouped by kind: "TLS 1.0 is still accepted, on 6 servers". Fix-now first.
import { useMemo, useState } from "react";
import { useApi, type LocatedFinding } from "../api";
import type { Load } from "../App";
import { ErrorState, LoadingRows, ProblemCard } from "../components";
import { subjectName } from "../inventory/derive";
import { groupProblems, type ProblemGroup } from "../words";

type Filter = "all" | "high" | "medium";

export function problemsSentence(groups: ProblemGroup[]): string {
  const now = groups.filter((g) => g.severity === "high");
  if (groups.length === 0) return "No problems: every server passes every check.";
  if (now.length === 0) return "Nothing to fix urgently. Some things need planning.";
  const top = now[0];
  return `${now.length} ${now.length === 1 ? "kind of problem needs" : "kinds of problem need"} fixing now. Start with "${top?.title}", on ${top?.servers.length === 1 ? "1 server" : `${top?.servers.length} servers`}.`;
}

export function ProblemsPage({ load }: { load: Load }) {
  const [loaded, retry] = useApi<{ findings: LocatedFinding[] }>("/api/findings");
  const [filter, setFilter] = useState<Filter>("all");
  const groups = useMemo(() => groupProblems(loaded.state === "ready" ? loaded.data.findings : []), [loaded]);
  const shown = groups.filter((g) => filter === "all" || g.severity === filter);
  const names = useMemo(
    () => Object.fromEntries((load.state === "ready" ? load.servers : []).flatMap((s) => s.certificates.map((c) => [c.fingerprint, subjectName(c.subject)]))),
    [load],
  );
  const count = (f: Filter) => groups.filter((g) => f === "all" || g.severity === f).length;

  return (
    <>
      <div className="title-row">
        <div>
          <h1>Problems</h1>
          <p className="sub">
            {loaded.state === "ready" && <strong>{problemsSentence(groups)} </strong>}
            Each kind of problem once, with why it matters, what to do, and which servers have it. "Fix now" can be attacked today; "Plan to fix" is safe today
            but not later.
          </p>
        </div>
      </div>
      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Show">
          {(
            [
              ["all", "All"],
              ["high", "Fix now"],
              ["medium", "Plan to fix"],
            ] as const
          ).map(([value, label]) => (
            <button key={value} aria-pressed={filter === value} onClick={() => setFilter(value)}>
              {label} {loaded.state === "ready" && <span className="count">{count(value)}</span>}
            </button>
          ))}
        </div>
      </div>
      {loaded.state === "loading" && <LoadingRows widths={[80, 320, 240]} />}
      {loaded.state === "error" && <ErrorState what="the problems" message={loaded.message} onRetry={retry} />}
      {loaded.state === "ready" && groups.length === 0 && <div className="empty">No problems. Every server passes every check, or nothing has been scanned yet.</div>}
      {loaded.state === "ready" && groups.length > 0 && (
        <div className="problem-list">
          {shown.map((g) => (
            <ProblemCard key={g.key} group={g} certificateNames={names} />
          ))}
        </div>
      )}
    </>
  );
}
