import { describe, expect, it } from "vitest";
import { signatureAlgorithm } from "./signature-algorithm.js";
import { fixtureDer } from "./fixtures.test-helper.js";

describe("signatureAlgorithm", () => {
  it("reads SHA-256 with RSA", () => {
    expect(signatureAlgorithm(fixtureDer("rsa-sha256.crt"))).toBe("sha256WithRSAEncryption");
  });

  it("reads ECDSA with SHA-256", () => {
    expect(signatureAlgorithm(fixtureDer("ec-p256.crt"))).toBe("ecdsa-with-SHA256");
  });

  it("reads SHA-1 with RSA, the weak one we must be able to report", () => {
    expect(signatureAlgorithm(fixtureDer("rsa-sha1.crt"))).toBe("sha1WithRSAEncryption");
  });

  it("refuses bytes that aren't a certificate", () => {
    expect(() => signatureAlgorithm(Buffer.from("not a certificate"))).toThrow();
  });

  it("refuses a certificate cut short, instead of reading past the end", () => {
    const cut = fixtureDer("rsa-sha256.crt").subarray(0, 40); // only the first 40 bytes
    expect(() => signatureAlgorithm(cut)).toThrow();
  });
});
