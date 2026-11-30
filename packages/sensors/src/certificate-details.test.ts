import { X509Certificate } from "node:crypto";
import { describe, expect, it } from "vitest";
import { certificateFromDer } from "./certificate-details.js";
import { fixture, fixtureDer } from "./fixtures.test-helper.js";

describe("certificateFromDer", () => {
  it("reads an RSA 2048 certificate signed with SHA-256", () => {
    const certificate = certificateFromDer(fixtureDer("rsa-sha256.crt"));
    expect(certificate.keyType).toBe("RSA");
    expect(certificate.keySize).toBe(2048);
    expect(certificate.signatureAlgorithm).toBe("sha256WithRSAEncryption");
    expect(certificate.subject).toBe("CN=localhost");
  });

  it("reads an EC P-256 certificate", () => {
    const certificate = certificateFromDer(fixtureDer("ec-p256.crt"));
    expect(certificate.keyType).toBe("EC");
    expect(certificate.keySize).toBe(256);
  });

  it("writes the fingerprint in our id format: 64 lowercase hex characters, no colons", () => {
    const certificate = certificateFromDer(fixtureDer("rsa-sha256.crt"));
    // The same fingerprint, worked out independently by Node, in its own "AB:CD:..." format
    const expected = new X509Certificate(fixture("rsa-sha256.crt")).fingerprint256.replaceAll(":", "").toLowerCase();
    expect(certificate.fingerprint).toBe(expected);
    expect(certificate.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });

  it("writes the expiry as an ISO date-time in the future", () => {
    const certificate = certificateFromDer(fixtureDer("rsa-sha256.crt"));
    expect(new Date(certificate.notAfter).getTime()).toBeGreaterThan(Date.now());
  });
});
