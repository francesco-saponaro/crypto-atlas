// What the findings, certificate and application pages work out from the API. Pure and tested.
import type { Application, LocatedFinding, Server } from "../api";
import { plural } from "../inventory/derive";

export type SeverityFilter = "all" | "high" | "medium" | "low";

// ── one certificate ─────────────────────────────────────────────────────────
export interface CertificateDetail {
  fingerprint: string;
  subject: string;
  keyType: string;
  keySize: number;
  signatureAlgorithm: string;
  notAfter: string;
  sensors: string[];
  lastSeen: string;
  servers: Server[]; // every server that presents it
  findings: LocatedFinding[]; // findings about this certificate, one per server that presents it
}

export function certificateDetail(servers: Server[], fingerprint: string): CertificateDetail | null {
  const using = servers.filter((s) => s.certificates.some((c) => c.fingerprint === fingerprint));
  const first = using[0]?.certificates.find((c) => c.fingerprint === fingerprint);
  if (!first) return null;
  const seen = using.flatMap((s) => s.certificates.filter((c) => c.fingerprint === fingerprint).flatMap((c) => c.seenBy));
  return {
    fingerprint,
    subject: first.subject,
    keyType: first.keyType,
    keySize: first.keySize,
    signatureAlgorithm: first.signatureAlgorithm,
    notAfter: first.notAfter,
    sensors: [...new Set(seen.map((e) => e.sensor))].sort(),
    lastSeen: seen.map((e) => e.scannedAt).sort().at(-1) ?? "",
    servers: using,
    findings: using.flatMap((s) => s.findings.filter((f) => f.certificateFingerprint === fingerprint).map((f) => ({ ...f, endpointId: s.id }))),
  };
}

// ── applications ─────────────────────────────────────────────────────────────
export const GRADE_WORDS = { ready: "Ready", "at-risk": "At risk", "not-ready": "Not ready" } as const;
export const GRADE_PILL = { ready: "pos", "at-risk": "warn", "not-ready": "neg" } as const;

export function applicationsSentence(apps: Application[]): string {
  if (apps.length === 0) return "No applications yet.";
  const ready = apps.filter((a) => a.readiness.grade === "ready").length;
  const worst = apps[0]; // the API sorts least ready first
  const lead = `${ready} of ${plural(apps.length, "application")} ${ready === 1 ? "is" : "are"} ready`;
  return worst && worst.readiness.grade !== "ready" ? `${lead}. ${worst.name} needs the most work, at ${worst.readiness.score}.` : `${lead}.`;
}

// What the score is made of, in plain words, so nobody has to trust a bare number:
// "Its weakest server is expired.badssl.com:443: 2 problems to fix now and 3 to plan."
// "100 − (2 × 25) − (3 × 10) = 20 out of 100."
export interface ScoreReason {
  who: string;
  sum: string;
}

export function scoreReason(app: Application): ScoreReason {
  const weakest = app.readiness.servers.find((s) => s.endpointId === app.readiness.weakestEndpoint);
  if (!weakest) return { who: "This application has no servers.", sum: "0 out of 100." };
  if (!weakest.scanned) {
    return { who: `${weakest.endpointId} has never been scanned.`, sum: "A server nobody has checked counts as 0 out of 100." };
  }
  const { high, medium, low } = weakest.findings;
  if (high + medium + low === 0) return { who: "Every server passes every check.", sum: "100 out of 100." };
  const parts = [high && `${high} ${high === 1 ? "problem" : "problems"} to fix now`, medium && `${medium} to plan`, low && `${low} minor`].filter(Boolean);
  const listed = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts[0];
  const steps = [high && `(${high} × 25)`, medium && `(${medium} × 10)`, low && `(${low} × 2)`].filter(Boolean);
  const raw = 100 - high * 25 - medium * 10 - low * 2;
  const floor = raw < 0 ? ", but never below 0, so 0" : "";
  return {
    who: `Its weakest server is ${weakest.endpointId}: ${listed}.`,
    sum: `100 − ${steps.join(" − ")} = ${String(raw).replace("-", "−")}${floor} out of 100.`,
  };
}
