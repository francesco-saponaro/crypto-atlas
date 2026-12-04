// The app's plain vocabulary, in one place, so every page says the same thing the same way.
// Severity is about time: "Fix now" can be attacked today; "Plan to fix" is safe today but not later.
import type { Finding, LocatedFinding, Server } from "./api";

type Severity = Finding["severity"];
type Rule = Finding["rule"];

export const SEVERITY: Record<Severity, { label: string; pill: string }> = {
  high: { label: "Fix now", pill: "neg" },
  medium: { label: "Plan to fix", pill: "warn" },
  low: { label: "Minor", pill: "" },
};

export interface Counts {
  high: number;
  medium: number;
  low: number;
}
export function countBySeverity(findings: Finding[]): Counts {
  return {
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
  };
}

// "2 to fix now, 1 to plan" / "Nothing to fix"
export function countWords(c: Counts): string {
  const parts = [c.high && `${c.high} to fix now`, c.medium && `${c.medium} to plan`, c.low && `${c.low} minor`].filter(Boolean);
  return parts.length ? parts.join(", ") : "Nothing to fix";
}

// One word for a server's state, from its worst problem
export interface Verdict {
  label: "Unsafe" | "Needs work" | "OK";
  pill: "neg" | "warn" | "pos";
}
export function verdict(findings: Finding[]): Verdict {
  const c = countBySeverity(findings);
  if (c.high > 0) return { label: "Unsafe", pill: "neg" };
  if (c.medium > 0) return { label: "Needs work", pill: "warn" };
  return { label: "OK", pill: "pos" };
}

// ── problems grouped by type: "TLS 1.0 is still accepted, on 6 servers" ─────
const EXPLAIN: Record<Rule, { why: string; todo: string }> = {
  "weak-tls-version": {
    why: "TLS 1.0 and 1.1 were retired in 2021. Their weaknesses are well known, and modern browsers no longer use them.",
    todo: "Turn them off on the server and keep TLS 1.2 and 1.3.",
  },
  "weak-signature": {
    why: "A SHA-1 or MD5 signature can be forged, so someone could pretend to be this server.",
    todo: "Have the certificate reissued, signed with SHA-256 or better.",
  },
  "short-rsa-key": {
    why: "RSA keys of 2048 bits are allowed only until 2030, and a quantum computer will break RSA keys of any size.",
    todo: "Move to a 3072-bit key now, and plan for post-quantum certificates.",
  },
  "no-post-quantum-key-exchange": {
    why: "Traffic recorded today could be decrypted later, once quantum computers exist (\"harvest now, decrypt later\").",
    todo: "Turn on the hybrid post-quantum key exchange X25519MLKEM768, supported by OpenSSL 3.5 and current browsers.",
  },
  "certificate-expiry": {
    why: "Browsers refuse an expired certificate, so visitors see a security warning.",
    todo: "Renew the certificate before it expires.",
  },
};

export interface ProblemGroup {
  key: string;
  rule: Rule;
  severity: Severity;
  title: string;
  why: string;
  todo: string;
  servers: string[];
  certificates: string[]; // fingerprints, for problems about a certificate
}

function groupOf(f: Finding): { key: string; title: string } {
  switch (f.rule) {
    case "weak-tls-version": {
      const version = f.title.replace(/ is accepted$/, "").replace("TLSv", "TLS ").replace("SSLv", "SSL ");
      return { key: `${f.rule}:${version}`, title: `${version} is still accepted` };
    }
    case "certificate-expiry":
      return f.severity === "high"
        ? { key: "certificate-expired", title: "Expired certificate" }
        : { key: "certificate-expiring", title: "Certificate expires within 30 days" };
    case "weak-signature":
      return { key: f.rule, title: "Certificate signed with SHA-1 or MD5" };
    case "short-rsa-key":
      return { key: f.rule, title: "RSA key shorter than 3072 bits" };
    case "no-post-quantum-key-exchange":
      return { key: f.rule, title: "No post-quantum key exchange" };
  }
}

const ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

// Fix-now groups first, then the ones on the most servers: the top of the list is where to start
export function groupProblems(findings: LocatedFinding[]): ProblemGroup[] {
  const groups = new Map<string, ProblemGroup>();
  for (const f of findings) {
    const { key, title } = groupOf(f);
    const g = groups.get(key) ?? { key, rule: f.rule, severity: f.severity, title, ...EXPLAIN[f.rule], servers: [], certificates: [] };
    if (!g.servers.includes(f.endpointId)) g.servers.push(f.endpointId);
    if (f.certificateFingerprint && !g.certificates.includes(f.certificateFingerprint)) g.certificates.push(f.certificateFingerprint);
    if (key === "certificate-expiring") g.why = "In a few weeks browsers will start refusing it and visitors will see a security warning.";
    if (key === "certificate-expired") g.todo = "Renew it now: it's already being refused.";
    groups.set(key, g);
  }
  return [...groups.values()]
    .map((g) => ({ ...g, servers: g.servers.sort() }))
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || b.servers.length - a.servers.length || a.title.localeCompare(b.title));
}

// A server's own problems, with the same plain titles and advice
export function serverProblems(server: Server): ProblemGroup[] {
  return groupProblems(server.findings.map((f) => ({ ...f, endpointId: server.id })));
}
