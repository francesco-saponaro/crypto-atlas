// The policy engine: five rules that look at one server's correlated record and list what's weak.
// Every finding carries its evidence (which sensor, which scan), so a person can check it.
// Pure: record and clock in, findings out. Nothing here reads or writes the database.
import { isPostQuantumGroup } from "@crypto-atlas/cbom";
import type { CorrelatedEndpoint, Evidence } from "./correlate.js";

export type Severity = "high" | "medium" | "low";
export type RuleId = "weak-tls-version" | "weak-signature" | "short-rsa-key" | "no-post-quantum-key-exchange" | "certificate-expiry";

export interface Finding {
  rule: RuleId;
  severity: Severity;
  title: string; // one line a person can read
  detail: string; // what exactly, and why it matters
  certificateFingerprint?: string; // set when the finding is about one certificate
  evidence: Evidence[]; // who saw it
}

// ── the thresholds, each with its reason ─────────────────────────────────────
// TLS 1.0 and 1.1 were formally deprecated in 2021 (RFC 8996); SSLv3 has been broken since POODLE (2014).
const WEAK_TLS = ["SSLv3", "TLSv1.0", "TLSv1.1"];
// SHA-1 and MD5 signatures can be forged: a collision for SHA-1 was shown in practice in 2017 (SHAttered).
const WEAK_SIGNATURE = /sha1|md5/i;
// RSA-2048 gives 112-bit security, which NIST allows only until 2030; RSA-3072 gives 128-bit (NIST SP 800-57).
const MIN_RSA_BITS = 3072;
// Warn this many days before a certificate expires; after that it's already broken.
export const EXPIRY_WARNING_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

// ── the five rules ───────────────────────────────────────────────────────────
// Each rule is a small function: one server in, zero or more findings out.
type Rule = (server: CorrelatedEndpoint, now: Date) => Finding[];

// 1. TLS 1.0, 1.1 or SSLv3 accepted. Judged on the UNION of what the sensors saw (weakest wins).
const weakTlsVersion: Rule = (server) =>
  server.tlsVersions
    .filter((fact) => WEAK_TLS.includes(fact.value))
    .map((fact) => ({
      rule: "weak-tls-version",
      severity: "high",
      title: `${fact.value} is accepted`,
      detail: `${fact.value} is deprecated and has known attacks. Turn it off and keep TLS 1.2 and 1.3.`,
      evidence: fact.seenBy,
    }));

// 2. A certificate signed with SHA-1 (or MD5)
const weakSignature: Rule = (server) =>
  server.certificates
    .filter((c) => WEAK_SIGNATURE.test(c.signatureAlgorithm))
    .map((c) => ({
      rule: "weak-signature",
      severity: "high",
      title: `Certificate signed with ${c.signatureAlgorithm}`,
      detail: "SHA-1 and MD5 signatures can be forged. Reissue the certificate with SHA-256 or better.",
      certificateFingerprint: c.fingerprint,
      evidence: c.seenBy,
    }));

// 3. An RSA key under 3072 bits
const shortRsaKey: Rule = (server) =>
  server.certificates
    .filter((c) => c.keyType === "RSA" && c.keySize < MIN_RSA_BITS)
    .map((c) => ({
      rule: "short-rsa-key",
      severity: "medium",
      title: `RSA key of ${c.keySize} bits`,
      detail: `Under ${MIN_RSA_BITS} bits. RSA-2048 is allowed by NIST only until 2030, and no RSA size survives a quantum computer.`,
      certificateFingerprint: c.fingerprint,
      evidence: c.seenBy,
    }));

// 4. No post-quantum key exchange: "harvest now, decrypt later" means today's traffic is already at risk
const noPostQuantum: Rule = (server) => {
  if (server.keyExchangeGroups.some((fact) => isPostQuantumGroup(fact.value))) return [];
  const seen = server.keyExchangeGroups.map((fact) => fact.value);
  return [
    {
      rule: "no-post-quantum-key-exchange",
      severity: "medium",
      title: "No post-quantum key exchange",
      detail:
        (seen.length ? `Only ${seen.join(", ")} seen. ` : "No key-exchange group reported. ") +
        "Traffic recorded today could be decrypted later by a quantum computer. Enable X25519MLKEM768.",
      // the reports this conclusion is drawn from
      evidence: server.reports,
    },
  ];
};

// 5. A certificate that has expired, or expires within 30 days
const certificateExpiry: Rule = (server, now) =>
  server.certificates.flatMap((c): Finding[] => {
    const daysLeft = Math.floor((new Date(c.notAfter).getTime() - now.getTime()) / DAY_MS);
    if (daysLeft >= EXPIRY_WARNING_DAYS) return [];
    const expired = daysLeft < 0;
    return [
      {
        rule: "certificate-expiry",
        severity: expired ? "high" : "medium",
        title: expired ? "Certificate has expired" : `Certificate expires in ${daysLeft} days`,
        detail: `Valid until ${c.notAfter.slice(0, 10)}. ${expired ? "Clients will refuse it." : "Renew it before clients start refusing it."}`,
        certificateFingerprint: c.fingerprint,
        evidence: c.seenBy,
      },
    ];
  });

export const RULES: readonly Rule[] = [weakTlsVersion, weakSignature, shortRsaKey, noPostQuantum, certificateExpiry];

// Run every rule on one server. `now` is passed in (dependency injection), so tests can fix the date.
export function evaluate(server: CorrelatedEndpoint, now: Date): Finding[] {
  const order: Record<Severity, number> = { high: 0, medium: 1, low: 2 };
  return RULES.flatMap((rule) => rule(server, now)).sort((a, b) => order[a.severity] - order[b.severity]);
}
