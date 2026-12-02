// Correlation: turns every sensor's separate reports into ONE record per server.
//   - Servers are matched on their id, host:port. Certificates are matched on their SHA-256 fingerprint.
//   - Nothing is merged away: every fact says which sensor and which scan reported it (the evidence).
//   - Only the LATEST scan from each sensor counts, so a problem fixed last week doesn't stay red forever.
//   - When sensors disagree, we judge by the weakest: if ANY sensor saw TLS 1.0 accepted, the server accepts
//     TLS 1.0. A sensor can miss something (a dropped connection), but it can't invent a handshake that
//     never happened. The disagreement is also flagged, so a person can look at it.
// Pure: data in, records out. No database here, so every rule is easy to test.
import { TLS_VERSIONS } from "./db/allowed-values.js";

export interface ObservationRow {
  endpointId: string;
  host: string;
  port: number;
  sourceId: string;
  scannedAt: Date;
  sensor: string;
  tlsVersions: string[];
  cipherSuites: string[];
  keyExchangeGroups: string[];
  chainTrusted: boolean | null;
}
export interface LinkRow {
  endpointId: string;
  certificateFingerprint: string;
  sourceId: string;
}
export interface CertificateRow {
  fingerprint: string;
  subject: string;
  keyType: string;
  keySize: number;
  signatureAlgorithm: string;
  notAfter: Date;
}

// Who said it, and in which scan
export interface Evidence {
  sensor: string;
  sourceId: string;
  scannedAt: string;
}
// One fact about a server, with everyone who reported it
export interface Fact {
  value: string;
  seenBy: Evidence[];
}
// Where the sensors' latest reports differ, and what each one said
export interface Disagreement {
  field: "tlsVersions" | "chainTrusted";
  bySensor: Record<string, string[]>;
}

export interface CorrelatedEndpoint {
  id: string;
  host: string;
  port: number;
  reports: Evidence[]; // the latest report from each sensor: the ones this record is built from
  tlsVersions: Fact[];
  cipherSuites: Fact[];
  keyExchangeGroups: Fact[];
  chainTrusted: boolean | null; // false if ANY sensor says untrusted; null if no sensor can tell
  certificates: (Omit<CertificateRow, "notAfter"> & { notAfter: string; seenBy: Evidence[]; alsoOn: string[] })[];
  disagreements: Disagreement[];
}

const evidence = (o: ObservationRow): Evidence => ({ sensor: o.sensor, sourceId: o.sourceId, scannedAt: o.scannedAt.toISOString() });

// Every value any report saw, each with the list of reports that saw it
function facts(reports: ObservationRow[], pick: (o: ObservationRow) => string[], order?: readonly string[]): Fact[] {
  const byValue = new Map<string, Evidence[]>();
  for (const report of reports) {
    for (const value of pick(report)) byValue.set(value, [...(byValue.get(value) ?? []), evidence(report)]);
  }
  const list = [...byValue].map(([value, seenBy]) => ({ value, seenBy }));
  const rank = (v: string) => (order ? order.indexOf(v) : 0);
  return list.sort((a, b) => rank(a.value) - rank(b.value) || a.value.localeCompare(b.value));
}

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((v) => b.includes(v));

export function correlate(observations: ObservationRow[], links: LinkRow[], certificates: CertificateRow[]): CorrelatedEndpoint[] {
  // 1. The latest report from each sensor, per server. Older scans are history, not the current state.
  const latest = new Map<string, Map<string, ObservationRow>>(); // endpoint -> sensor -> report
  for (const o of observations) {
    const bySensor = latest.get(o.endpointId) ?? new Map<string, ObservationRow>();
    const current = bySensor.get(o.sensor);
    if (!current || o.scannedAt > current.scannedAt) bySensor.set(o.sensor, o);
    latest.set(o.endpointId, bySensor);
  }

  // 2. Which certificates each server presents, from those latest reports only
  const currentSources = new Set([...latest.values()].flatMap((m) => [...m.values()].map((o) => o.sourceId)));
  const reportFor = (endpointId: string, sourceId: string) =>
    [...(latest.get(endpointId)?.values() ?? [])].find((o) => o.sourceId === sourceId);
  const certificatesOf = new Map<string, Map<string, Evidence[]>>(); // endpoint -> fingerprint -> evidence
  const serversOf = new Map<string, Set<string>>(); // fingerprint -> endpoints: the dependency map
  for (const link of links) {
    const report = currentSources.has(link.sourceId) ? reportFor(link.endpointId, link.sourceId) : undefined;
    if (!report) continue;
    const byFingerprint = certificatesOf.get(link.endpointId) ?? new Map<string, Evidence[]>();
    byFingerprint.set(link.certificateFingerprint, [...(byFingerprint.get(link.certificateFingerprint) ?? []), evidence(report)]);
    certificatesOf.set(link.endpointId, byFingerprint);
    serversOf.set(link.certificateFingerprint, (serversOf.get(link.certificateFingerprint) ?? new Set()).add(link.endpointId));
  }
  const certificateByFingerprint = new Map(certificates.map((c) => [c.fingerprint, c]));

  // 3. One record per server
  return [...latest.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([id, bySensor]): CorrelatedEndpoint => {
      const reports = [...bySensor.values()].sort((a, b) => a.sensor.localeCompare(b.sensor));
      const first = reports[0] as ObservationRow; // every server in `latest` has at least one report

      // Trust: only sensors that can tell (the probe) count. Weakest wins: one "false" makes it false.
      const trustReports = reports.filter((r) => r.chainTrusted !== null);
      const chainTrusted = trustReports.length === 0 ? null : trustReports.every((r) => r.chainTrusted === true);

      // Disagreements. Only TLS versions and trust are compared: cipher suites and key-exchange groups are
      // EXPECTED to differ, because the probe sees only what the server picked and Nmap sees everything it accepts.
      const disagreements: Disagreement[] = [];
      if (reports.length > 1 && !reports.every((r) => sameSet(r.tlsVersions, first.tlsVersions))) {
        disagreements.push({ field: "tlsVersions", bySensor: Object.fromEntries(reports.map((r) => [r.sensor, r.tlsVersions])) });
      }
      if (trustReports.length > 1 && !trustReports.every((r) => r.chainTrusted === trustReports[0]?.chainTrusted)) {
        disagreements.push({ field: "chainTrusted", bySensor: Object.fromEntries(trustReports.map((r) => [r.sensor, [String(r.chainTrusted)]])) });
      }

      const certs = [...(certificatesOf.get(id) ?? new Map<string, Evidence[]>())].flatMap(([fingerprint, seenBy]) => {
        const c = certificateByFingerprint.get(fingerprint);
        if (!c) return []; // can't happen: the database's foreign key guarantees the certificate exists
        const alsoOn = [...(serversOf.get(fingerprint) ?? [])].filter((other) => other !== id).sort();
        return [{ ...c, notAfter: c.notAfter.toISOString(), seenBy, alsoOn }];
      });

      return {
        id,
        host: first.host,
        port: first.port,
        reports: reports.map(evidence),
        tlsVersions: facts(reports, (r) => r.tlsVersions, TLS_VERSIONS), // the UNION: weakest wins
        cipherSuites: facts(reports, (r) => r.cipherSuites),
        keyExchangeGroups: facts(reports, (r) => r.keyExchangeGroups),
        chainTrusted,
        certificates: certs,
        disagreements,
      };
    });
}
