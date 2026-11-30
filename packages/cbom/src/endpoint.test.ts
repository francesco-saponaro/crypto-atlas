import { describe, expect, it } from "vitest";
import { EndpointSchema } from "./endpoint.js";

// One complete, valid endpoint. Each test breaks exactly ONE thing.
const valid = {
  host: "shop.example.com",
  port: 443,
  tlsVersions: ["TLSv1.2", "TLSv1.3"],
  cipherSuites: ["TLS_AES_128_GCM_SHA256"],
  keyExchangeGroups: ["X25519MLKEM768"],
  certificateFingerprints: ["b".repeat(64)],
};

describe("EndpointSchema", () => {
  it("accepts a complete, valid endpoint", () => {
    expect(EndpointSchema.safeParse(valid).success).toBe(true);
  });

  it("accepts a weak endpoint, because we must be able to record it to report it", () => {
    expect(EndpointSchema.safeParse({ ...valid, tlsVersions: ["TLSv1.0"] }).success).toBe(true);
  });

  it("rejects port 0", () => {
    expect(EndpointSchema.safeParse({ ...valid, port: 0 }).success).toBe(false);
  });

  it("rejects a TLS version that doesn't exist", () => {
    expect(EndpointSchema.safeParse({ ...valid, tlsVersions: ["TLSv1.4"] }).success).toBe(false);
  });

  it("rejects an empty list of TLS versions", () => {
    expect(EndpointSchema.safeParse({ ...valid, tlsVersions: [] }).success).toBe(false);
  });

  it("rejects an empty host", () => {
    expect(EndpointSchema.safeParse({ ...valid, host: "" }).success).toBe(false);
  });

  it("rejects a bad fingerprint in the certificate list", () => {
    expect(EndpointSchema.safeParse({ ...valid, certificateFingerprints: ["not-a-fingerprint"] }).success).toBe(false);
  });

  it("rejects an oversized list, so one upload can't flood the database", () => {
    const tooMany = Array.from({ length: 201 }, (_, i) => `CIPHER_${i}`); // 201 made-up cipher names
    expect(EndpointSchema.safeParse({ ...valid, cipherSuites: tooMany }).success).toBe(false);
  });

  it("rejects an unknown extra field", () => {
    expect(EndpointSchema.safeParse({ ...valid, hacked: true }).success).toBe(false);
  });
});
