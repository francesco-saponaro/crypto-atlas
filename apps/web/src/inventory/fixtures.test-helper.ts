// Two servers shaped exactly like the API's answer, taken from the real 30 Nov and 1 Dec 2026 scans:
// ecc256 (the two sensors disagree on TLS versions) and pq.cloudflareresearch.com (post-quantum).
import type { Server } from "../api";

const probe = { sensor: "tls-probe", sourceId: "probe-30-nov", scannedAt: "2026-11-30T11:07:35.178Z" };
const nmap = { sensor: "nmap", sourceId: "nmap-1-dec", scannedAt: "2026-12-01T15:28:35.000Z" };

const letsEncryptYE1 = {
  fingerprint: "a2372d06".padEnd(64, "0"),
  subject: "C=US\nO=Let's Encrypt\nCN=YE1",
  keyType: "EC",
  keySize: 384,
  signatureAlgorithm: "ecdsa-with-SHA384",
  notAfter: "2028-09-02T23:59:59.000Z",
  seenBy: [probe],
};

export const ecc256: Server = {
  id: "ecc256.badssl.com:443",
  host: "ecc256.badssl.com",
  port: 443,
  reports: [nmap, probe],
  tlsVersions: [
    { value: "TLSv1.0", seenBy: [probe] },
    { value: "TLSv1.1", seenBy: [nmap, probe] },
    { value: "TLSv1.2", seenBy: [probe] },
  ],
  cipherSuites: [{ value: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", seenBy: [nmap, probe] }],
  keyExchangeGroups: [{ value: "secp256r1", seenBy: [nmap, probe] }],
  chainTrusted: true,
  certificates: [
    {
      fingerprint: "f9e44a05".padEnd(64, "0"),
      subject: "CN=*.badssl.com",
      keyType: "EC",
      keySize: 256,
      signatureAlgorithm: "ecdsa-with-SHA384",
      notAfter: "2026-12-28T23:59:59.000Z",
      seenBy: [probe],
      alsoOn: [],
    },
    { ...letsEncryptYE1, alsoOn: ["pq.cloudflareresearch.com:443"] },
  ],
  disagreements: [{ field: "tlsVersions", bySensor: { nmap: ["TLSv1.1"], "tls-probe": ["TLSv1.0", "TLSv1.1", "TLSv1.2"] } }],
  findings: [
    { rule: "weak-tls-version", severity: "high", title: "TLSv1.0 is accepted", detail: "", evidence: [probe] },
    { rule: "weak-tls-version", severity: "high", title: "TLSv1.1 is accepted", detail: "", evidence: [nmap, probe] },
    { rule: "no-post-quantum-key-exchange", severity: "medium", title: "No post-quantum key exchange", detail: "", evidence: [nmap, probe] },
  ],
};

export const pq: Server = {
  ...ecc256,
  id: "pq.cloudflareresearch.com:443",
  host: "pq.cloudflareresearch.com",
  tlsVersions: [
    { value: "TLSv1.2", seenBy: [nmap, probe] },
    { value: "TLSv1.3", seenBy: [nmap, probe] },
  ],
  keyExchangeGroups: [
    { value: "X25519", seenBy: [nmap, probe] },
    { value: "X25519MLKEM768", seenBy: [nmap, probe] },
  ],
  certificates: [{ ...letsEncryptYE1, alsoOn: ["ecc256.badssl.com:443"] }],
  disagreements: [],
  findings: [],
};
