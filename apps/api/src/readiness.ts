// Turns findings into something a person can act on:
//   1. one list of every finding, worst first: "start here"
//   2. a readiness score per application: "is the Shop ready?"
// Pure: findings in, ranking and scores out.
import type { Finding, Severity } from "./policy.js";

// ── 1. worst first ───────────────────────────────────────────────────────────
export interface LocatedFinding extends Finding {
  endpointId: string; // which server it's on
}

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

// High before medium before low; within a severity, servers with more problems first, then by name.
// The same input always gives the same order, so the list never jumps around between refreshes.
export function worstFirst(findings: LocatedFinding[]): LocatedFinding[] {
  const perServer = new Map<string, number>();
  for (const f of findings) perServer.set(f.endpointId, (perServer.get(f.endpointId) ?? 0) + 1);
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      (perServer.get(b.endpointId) ?? 0) - (perServer.get(a.endpointId) ?? 0) ||
      a.endpointId.localeCompare(b.endpointId) ||
      a.rule.localeCompare(b.rule),
  );
}

// ── 2. the readiness score ───────────────────────────────────────────────────
// Each server starts at 100 and loses points per finding. Simple on purpose: anyone can check it by hand.
export const PENALTY: Record<Severity, number> = { high: 25, medium: 10, low: 2 };

export function serverScore(findings: Finding[]): number {
  const lost = findings.reduce((sum, f) => sum + PENALTY[f.severity], 0);
  return Math.max(0, 100 - lost); // never below 0
}

export type Grade = "ready" | "at-risk" | "not-ready";
export function grade(score: number): Grade {
  if (score >= 90) return "ready"; // nothing serious left
  if (score >= 60) return "at-risk"; // medium problems to plan for
  return "not-ready"; // high problems to fix now
}

export interface ServerReadiness {
  endpointId: string;
  scanned: boolean;
  score: number;
  findings: { high: number; medium: number; low: number };
}
export interface ApplicationReadiness {
  score: number;
  grade: Grade;
  weakestEndpoint: string | null; // the server that sets the score
  servers: ServerReadiness[];
  findings: LocatedFinding[]; // all of the application's findings, worst first
}

// An application is as ready as its WEAKEST server (weakest wins, again): a shop with one server still on
// TLS 1.0 isn't ready, however good the others are. A server never scanned scores 0: unknown is not safe.
export function applicationReadiness(endpointIds: string[], findingsByServer: Map<string, Finding[]>): ApplicationReadiness {
  const servers = endpointIds.map((endpointId): ServerReadiness => {
    const findings = findingsByServer.get(endpointId);
    const count = (s: Severity) => (findings ?? []).filter((f) => f.severity === s).length;
    return {
      endpointId,
      scanned: findings !== undefined,
      score: findings === undefined ? 0 : serverScore(findings),
      findings: { high: count("high"), medium: count("medium"), low: count("low") },
    };
  });
  const weakest = servers.reduce<ServerReadiness | undefined>((w, s) => (!w || s.score < w.score ? s : w), undefined);
  const score = weakest?.score ?? 0; // an application with no servers has nothing proven safe
  return {
    score,
    grade: grade(score),
    weakestEndpoint: weakest?.endpointId ?? null,
    servers,
    findings: worstFirst(endpointIds.flatMap((id) => (findingsByServer.get(id) ?? []).map((f) => ({ ...f, endpointId: id })))),
  };
}
