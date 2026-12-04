// An application and findings shaped exactly like the API's answers, from the real seeded scans.
import type { Application, LocatedFinding } from "../api";

const probe = { sensor: "tls-probe", sourceId: "probe-30-nov", scannedAt: "2026-11-30T11:07:35.178Z" };

export const findings: LocatedFinding[] = [
  { endpointId: "tls-v1-0.badssl.com:1010", rule: "weak-tls-version", severity: "high", title: "TLSv1.0 is accepted", detail: "Turn it off.", evidence: [probe] },
  { endpointId: "expired.badssl.com:443", rule: "certificate-expiry", severity: "high", title: "Certificate has expired", detail: "Valid until 2015-04-12.", certificateFingerprint: "b".repeat(64), evidence: [probe] },
  { endpointId: "rsa2048.badssl.com:443", rule: "short-rsa-key", severity: "medium", title: "RSA key of 2048 bits", detail: "Under 3072 bits.", evidence: [probe] },
];

export const legacyLab: Application = {
  id: "app-1",
  name: "Legacy TLS lab",
  description: "Servers kept on old TLS versions on purpose",
  endpointIds: ["tls-v1-0.badssl.com:1010", "tls-v1-2.badssl.com:1012"],
  readiness: {
    score: 40,
    grade: "not-ready",
    weakestEndpoint: "tls-v1-0.badssl.com:1010",
    servers: [
      { endpointId: "tls-v1-0.badssl.com:1010", scanned: true, score: 40, findings: { high: 2, medium: 1, low: 0 } },
      { endpointId: "tls-v1-2.badssl.com:1012", scanned: true, score: 65, findings: { high: 1, medium: 1, low: 0 } },
    ],
    findings: [findings[0] as LocatedFinding],
  },
};

export const pilot: Application = {
  ...legacyLab,
  id: "app-2",
  name: "Post-quantum pilot",
  description: null,
  endpointIds: ["pq.cloudflareresearch.com:443"],
  readiness: {
    score: 100,
    grade: "ready",
    weakestEndpoint: "pq.cloudflareresearch.com:443",
    servers: [{ endpointId: "pq.cloudflareresearch.com:443", scanned: true, score: 100, findings: { high: 0, medium: 0, low: 0 } }],
    findings: [],
  },
};
