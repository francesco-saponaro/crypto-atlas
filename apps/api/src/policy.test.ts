import { describe, expect, it } from "vitest";
import type { CorrelatedEndpoint, Evidence } from "./correlate.js";
import { evaluate, type RuleId } from "./policy.js";

const NOW = new Date("2026-12-03T00:00:00Z"); // a fixed "today", so expiry tests never change
const seen: Evidence[] = [{ sensor: "tls-probe", sourceId: "s1", scannedAt: "2026-12-01T00:00:00.000Z" }];
const fact = (value: string) => ({ value, seenBy: seen });

// A server with nothing wrong: TLS 1.2 and 1.3, post-quantum key exchange, a strong certificate
function healthy(overrides: Partial<CorrelatedEndpoint> = {}): CorrelatedEndpoint {
  return {
    id: "shop.example.com:443",
    host: "shop.example.com",
    port: 443,
    reports: seen,
    tlsVersions: [fact("TLSv1.2"), fact("TLSv1.3")],
    cipherSuites: [],
    keyExchangeGroups: [fact("X25519MLKEM768"), fact("X25519")],
    chainTrusted: true,
    certificates: [certificate()],
    disagreements: [],
    ...overrides,
  };
}
function certificate(overrides: Partial<CorrelatedEndpoint["certificates"][number]> = {}) {
  return {
    fingerprint: "a".repeat(64),
    subject: "CN=shop.example.com",
    keyType: "EC",
    keySize: 256,
    signatureAlgorithm: "ecdsa-with-SHA256",
    notAfter: "2027-06-01T00:00:00.000Z",
    seenBy: seen,
    alsoOn: [],
    ...overrides,
  };
}
const rules = (server: CorrelatedEndpoint): RuleId[] => evaluate(server, NOW).map((f) => f.rule);

describe("the policy engine", () => {
  it("finds nothing on a healthy server", () => {
    expect(evaluate(healthy(), NOW)).toEqual([]);
  });

  describe("1. TLS 1.0 or 1.1", () => {
    it("flags each old version accepted, as high, with who saw it", () => {
      const findings = evaluate(healthy({ tlsVersions: [fact("TLSv1.0"), fact("TLSv1.1"), fact("TLSv1.2")] }), NOW);
      expect(findings.map((f) => f.title)).toEqual(["TLSv1.0 is accepted", "TLSv1.1 is accepted"]);
      expect(findings[0]?.severity).toBe("high");
      expect(findings[0]?.evidence).toEqual(seen);
    });
  });

  describe("2. SHA-1 signature", () => {
    it("flags a certificate signed with SHA-1", () => {
      const server = healthy({ certificates: [certificate({ signatureAlgorithm: "sha1WithRSAEncryption", keyType: "RSA", keySize: 4096 })] });
      expect(rules(server)).toEqual(["weak-signature"]);
    });

    it("flags MD5 too, and the ECDSA spelling of SHA-1", () => {
      for (const algorithm of ["md5WithRSAEncryption", "ecdsa-with-SHA1"]) {
        expect(rules(healthy({ certificates: [certificate({ signatureAlgorithm: algorithm })] }))).toEqual(["weak-signature"]);
      }
    });

    it("doesn't flag SHA-256: no false alarms", () => {
      expect(rules(healthy({ certificates: [certificate({ signatureAlgorithm: "sha256WithRSAEncryption", keyType: "RSA", keySize: 3072 })] }))).toEqual([]);
    });
  });

  describe("3. RSA under 3072", () => {
    it("flags RSA-2048 (the rsa2048.badssl.com case) as medium", () => {
      const [finding] = evaluate(healthy({ certificates: [certificate({ keyType: "RSA", keySize: 2048, signatureAlgorithm: "sha256WithRSAEncryption" })] }), NOW);
      expect(finding).toMatchObject({ rule: "short-rsa-key", severity: "medium", title: "RSA key of 2048 bits" });
    });

    it("accepts RSA-3072 exactly, and doesn't apply the RSA rule to EC keys", () => {
      expect(rules(healthy({ certificates: [certificate({ keyType: "RSA", keySize: 3072 })] }))).toEqual([]);
      expect(rules(healthy({ certificates: [certificate({ keyType: "EC", keySize: 256 })] }))).toEqual([]);
    });
  });

  describe("4. no post-quantum key exchange", () => {
    it("flags a server that only offers classical groups, naming them", () => {
      const [finding] = evaluate(healthy({ keyExchangeGroups: [fact("X25519"), fact("secp256r1")] }), NOW);
      expect(finding?.rule).toBe("no-post-quantum-key-exchange");
      expect(finding?.detail).toContain("Only X25519, secp256r1 seen");
    });

    it("flags a server where no sensor saw any group: no evidence of safety is not safety", () => {
      expect(rules(healthy({ keyExchangeGroups: [] }))).toEqual(["no-post-quantum-key-exchange"]);
    });

    it("is satisfied by the hybrid group, like on pq.cloudflareresearch.com", () => {
      expect(rules(healthy({ keyExchangeGroups: [fact("X25519MLKEM768")] }))).toEqual([]);
    });
  });

  describe("5. certificate expiring soon", () => {
    it("warns as medium within 30 days", () => {
      const [finding] = evaluate(healthy({ certificates: [certificate({ notAfter: "2026-12-20T00:00:00.000Z" })] }), NOW);
      expect(finding).toMatchObject({ rule: "certificate-expiry", severity: "medium", title: "Certificate expires in 17 days" });
    });

    it("flags an expired certificate as high (the expired.badssl.com case)", () => {
      const [finding] = evaluate(healthy({ certificates: [certificate({ notAfter: "2015-04-12T23:59:59.000Z" })] }), NOW);
      expect(finding).toMatchObject({ severity: "high", title: "Certificate has expired" });
    });

    it("is quiet at 30 days or more", () => {
      expect(rules(healthy({ certificates: [certificate({ notAfter: "2027-01-02T00:00:00.000Z" })] }))).toEqual([]);
    });
  });

  it("lists high findings before medium ones", () => {
    const server = healthy({
      tlsVersions: [fact("TLSv1.0"), fact("TLSv1.2")],
      keyExchangeGroups: [fact("X25519")],
      certificates: [certificate({ keyType: "RSA", keySize: 2048, signatureAlgorithm: "sha1WithRSAEncryption" })],
    });
    expect(evaluate(server, NOW).map((f) => f.severity)).toEqual(["high", "high", "medium", "medium"]);
  });
});
