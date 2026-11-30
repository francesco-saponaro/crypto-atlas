import { describe, expect, it } from "vitest";
import { CertificateSchema } from "./certificate.js";

// One complete, valid certificate. Each test below copies it and breaks exactly ONE thing,
// so when a test fails we know which rule caused it.
const valid = {
  fingerprint: "a".repeat(64), // 64 lowercase hex characters
  subject: "shop.example.com",
  keyType: "RSA",
  keySize: 2048,
  signatureAlgorithm: "sha256WithRSAEncryption",
  notAfter: "2027-03-01T00:00:00Z",
};

describe("CertificateSchema", () => {
  it("accepts a complete, valid certificate", () => {
    expect(CertificateSchema.safeParse(valid).success).toBe(true); // safeParse never throws: it answers true or false
  });

  it("rejects a fingerprint that is too short", () => {
    expect(CertificateSchema.safeParse({ ...valid, fingerprint: "a".repeat(63) }).success).toBe(false);
    //                                     ^ "...valid" copies every field, then we overwrite just one
  });

  it("rejects a fingerprint with a character that isn't hex", () => {
    expect(CertificateSchema.safeParse({ ...valid, fingerprint: "g".repeat(64) }).success).toBe(false);
  });

  it("rejects an uppercase fingerprint, so one id can't be written two ways", () => {
    expect(CertificateSchema.safeParse({ ...valid, fingerprint: "A".repeat(64) }).success).toBe(false);
  });

  it("rejects a key type we don't know", () => {
    expect(CertificateSchema.safeParse({ ...valid, keyType: "DSA" }).success).toBe(false);
  });

  it("rejects a key size that isn't a whole number", () => {
    expect(CertificateSchema.safeParse({ ...valid, keySize: 2048.5 }).success).toBe(false);
  });

  it("rejects an expiry that isn't a date", () => {
    expect(CertificateSchema.safeParse({ ...valid, notAfter: "next March" }).success).toBe(false);
  });

  it("rejects an unknown extra field", () => {
    expect(CertificateSchema.safeParse({ ...valid, hacked: true }).success).toBe(false);
  });

  it("rejects a missing field", () => {
    const withoutSubject: Record<string, unknown> = { ...valid }; // a copy we're allowed to change
    delete withoutSubject.subject; // take "subject" out, keep the rest
    expect(CertificateSchema.safeParse(withoutSubject).success).toBe(false);
  });
});
