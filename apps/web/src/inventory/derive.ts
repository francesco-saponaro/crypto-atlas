// Everything the inventory page works out from the API's records. Pure: data in, data out, tested on its own.
import type { Evidence, Server } from "../api";

// The sensors' names as a person reads them
export const SENSOR_NAMES: Record<string, string> = { "tls-probe": "TLS probe", nmap: "Nmap" };
export const sensorName = (id: string) => SENSOR_NAMES[id] ?? id;

// ── the TLS strip: one cell per version ─────────────────────────────────────
export const STRIP_VERSIONS = ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"] as const;
const WEAK = new Set(["SSLv3", "TLSv1.0", "TLSv1.1"]);

export interface TlsCell {
  version: string;
  label: string; // "1.2"
  accepted: boolean;
  weak: boolean; // accepted AND deprecated
  seenBy: string[]; // the sensors that saw it accepted
  partial: boolean; // accepted, but not every sensor that reported this server saw it: a disagreement
}

export function tlsCells(server: Server): TlsCell[] {
  const sensors = server.reports.length;
  // SSLv3 gets a cell only when a server actually accepts it, so the usual strip stays four wide
  const versions = server.tlsVersions.some((f) => f.value === "SSLv3") ? ["SSLv3", ...STRIP_VERSIONS] : [...STRIP_VERSIONS];
  return versions.map((version) => {
    const fact = server.tlsVersions.find((f) => f.value === version);
    const seenBy = [...new Set((fact?.seenBy ?? []).map((e) => e.sensor))];
    return {
      version,
      label: version.replace("TLSv", "").replace("SSLv", "SSL "),
      accepted: Boolean(fact),
      weak: Boolean(fact) && WEAK.has(version),
      seenBy,
      partial: Boolean(fact) && seenBy.length < sensors,
    };
  });
}

// ── what each sensor saw, for the evidence panel ─────────────────────────────
export interface SensorReport {
  sensor: string;
  scannedAt: string;
  tlsVersions: string[];
  keyExchangeGroups: string[];
  cipherSuites: number;
}

export function reportsBySensor(server: Server): SensorReport[] {
  const saw = (facts: Server["tlsVersions"], e: Evidence) =>
    facts.filter((f) => f.seenBy.some((s) => s.sourceId === e.sourceId && s.sensor === e.sensor)).map((f) => f.value);
  return server.reports.map((e) => ({
    sensor: e.sensor,
    scannedAt: e.scannedAt,
    tlsVersions: saw(server.tlsVersions, e),
    keyExchangeGroups: saw(server.keyExchangeGroups, e),
    cipherSuites: saw(server.cipherSuites, e).length,
  }));
}

// ── certificates, one row per fingerprint across every server ────────────────
export interface CertificateRow {
  fingerprint: string;
  subject: string;
  keyType: string;
  keySize: number;
  signatureAlgorithm: string;
  notAfter: string;
  servers: string[];
  sensors: string[];
  lastSeen: string; // the newest scan that saw it
  findings: number; // findings about this certificate, on every server that presents it, counted once
}

export function certificatesFrom(servers: Server[]): CertificateRow[] {
  const rows = new Map<string, CertificateRow>();
  for (const server of servers) {
    for (const c of server.certificates) {
      const row = rows.get(c.fingerprint) ?? {
        fingerprint: c.fingerprint,
        subject: c.subject,
        keyType: c.keyType,
        keySize: c.keySize,
        signatureAlgorithm: c.signatureAlgorithm,
        notAfter: c.notAfter,
        servers: [],
        sensors: [],
        lastSeen: "",
        findings: new Set(server.findings.filter((f) => f.certificateFingerprint === c.fingerprint).map((f) => f.rule)).size,
      };
      row.servers = [...new Set([...row.servers, server.id])].sort();
      row.sensors = [...new Set([...row.sensors, ...c.seenBy.map((e) => e.sensor)])].sort();
      row.lastSeen = [row.lastSeen, ...c.seenBy.map((e) => e.scannedAt)].sort().at(-1) ?? "";
      rows.set(c.fingerprint, row);
    }
  }
  // Soonest expiry first: the certificate that needs a person next is at the top
  return [...rows.values()].sort((a, b) => a.notAfter.localeCompare(b.notAfter) || a.subject.localeCompare(b.subject));
}

// ── the line under the title: the one finding that matters most ─────────────
export interface Summary {
  servers: number;
  weakTls: number; // servers that accept TLS 1.0, 1.1 or SSLv3
  disagreements: number; // servers where the sensors' latest scans disagree
  latestScan: string | null;
}

export function summarise(servers: Server[]): Summary {
  return {
    servers: servers.length,
    weakTls: servers.filter((s) => s.tlsVersions.some((f) => WEAK.has(f.value))).length,
    disagreements: servers.filter((s) => s.disagreements.length > 0).length,
    latestScan: servers.flatMap((s) => s.reports.map((r) => r.scannedAt)).sort().at(-1) ?? null,
  };
}

// A certificate's subject as a person reads it: its common name ("*.badssl.com"), else its organisation,
// else the whole subject. The full subject stays one hover away.
export function subjectName(subject: string): string {
  const field = (key: string) => new RegExp(`(?:^|[\\s,/])${key}=(.+?)(?=\\s*[,/]?\\s*[A-Z]{1,2}=|$)`).exec(subject)?.[1]?.trim();
  return field("CN") ?? field("O") ?? subject;
}

// ── small formatting helpers ─────────────────────────────────────────────────
export const DAY_MS = 24 * 60 * 60 * 1000;
export const isoDate = (iso: string) => iso.slice(0, 10);
export function daysFrom(iso: string, now: Date): number {
  return Math.floor((new Date(iso).getTime() - now.getTime()) / DAY_MS);
}
export function expiryWords(iso: string, now: Date): string {
  const days = daysFrom(iso, now);
  if (days < 0) return `Expired ${-days} days ago`;
  if (days === 0) return "Expires today";
  return `In ${days} days`;
}
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-GB")} ${n === 1 ? one : many}`;

// Search: every word typed must appear somewhere in the row's text
export function matches(haystack: string[], query: string): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const text = haystack.join(" ").toLowerCase();
  return words.every((w) => text.includes(w));
}

// ── plain summaries for the servers list and the server page ─────────────────
export interface TlsSummary {
  accepted: string[]; // "1.0", "1.1", "1.2"...
  outdated: string[]; // the accepted ones that are retired
  disputed: { version: string; seenBy: string[] }[]; // accepted, but not every scanner saw it
}

export function tlsSummary(server: Server): TlsSummary {
  const cells = tlsCells(server).filter((c) => c.accepted);
  return {
    accepted: cells.map((c) => c.label),
    outdated: cells.filter((c) => c.weak).map((c) => c.label),
    disputed: cells.filter((c) => c.partial).map((c) => ({ version: c.label, seenBy: c.seenBy })),
  };
}

const list = (items: string[]) => (items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items.at(-1)}` : items[0] ?? "");

// "The TLS probe saw TLS 1.0 and 1.2 accepted; Nmap didn't." Null when the scanners agree.
export function disagreementSentence(server: Server): string | null {
  const { disputed } = tlsSummary(server);
  if (disputed.length === 0) return null;
  const sensors = server.reports.map((r) => r.sensor);
  const bySeer = new Map<string, string[]>();
  for (const d of disputed) {
    const key = d.seenBy.join(",");
    bySeer.set(key, [...(bySeer.get(key) ?? []), `TLS ${d.version}`]);
  }
  return (
    [...bySeer]
      .map(([seers, versions]) => {
        const saw = seers.split(",");
        const missed = sensors.filter((s) => !saw.includes(s));
        const them = versions.length === 1 ? "it" : "them";
        return `${startOfSentence(list(saw.map(sensorName)))} found that this server accepts ${list(versions)}. ${startOfSentence(list(missed.map(sensorName)))} didn't report ${them}`;
      })
      .join(". ") + "."
  );
}

// "TLS probe" reads better as "The TLS probe" at the start of a sentence; "Nmap" is a name
const startOfSentence = (scanners: string) => (scanners.startsWith("TLS probe") ? `The ${scanners}` : scanners);

// Which scanners have results for this server. A scanner that ran (it has results for other servers) but has nothing
// for this one is "missing", with the date it last ran, so the page can say so instead of leaving a silent gap.
export interface ScannedBy {
  words: string; // "TLS probe and Nmap" / "TLS probe only"
  missing: { sensor: string; lastScan: string }[];
}
export function scannedBy(server: Server, all: Server[]): ScannedBy {
  const lastScan = new Map<string, string>(); // every scanner that ran, and its latest scan
  for (const s of all) for (const r of s.reports) if ((lastScan.get(r.sensor) ?? "") < r.scannedAt) lastScan.set(r.sensor, r.scannedAt);
  const order = (a: string, b: string) => Object.keys(SENSOR_NAMES).indexOf(a) - Object.keys(SENSOR_NAMES).indexOf(b);
  const has = [...new Set(server.reports.map((r) => r.sensor))].sort(order);
  const missing = [...lastScan].filter(([sensor]) => !has.includes(sensor)).map(([sensor, at]) => ({ sensor, lastScan: at }));
  const names = has.map(sensorName);
  return { words: missing.length === 0 ? list(names) : `${list(names)} only`, missing };
}

export const isPostQuantum = (group: string) => /MLKEM/i.test(group);
export const quantumSafe = (server: Server) => server.keyExchangeGroups.some((g) => isPostQuantum(g.value));

// The certificate the server itself presents (the first in its chain)
export const leafCertificate = (server: Server) => server.certificates[0] ?? null;
