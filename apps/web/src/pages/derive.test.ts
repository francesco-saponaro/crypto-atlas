import { describe, expect, it } from "vitest";
import { applicationsSentence, certificateDetail, scoreReason } from "./derive";
import { legacyLab, pilot } from "./fixtures.test-helper";
import { ecc256, pq } from "../inventory/fixtures.test-helper";

describe("certificateDetail", () => {
  it("finds every server that presents a certificate", () => {
    const shared = ecc256.certificates[1]?.fingerprint ?? "";
    expect(certificateDetail([ecc256, pq], shared)?.servers.map((s) => s.id)).toEqual(["ecc256.badssl.com:443", "pq.cloudflareresearch.com:443"]);
  });

  it("answers null for a certificate no server presents", () => {
    expect(certificateDetail([ecc256, pq], "f".repeat(64))).toBeNull();
  });
});

describe("applications", () => {
  it("says how many are ready, and which needs the most work", () => {
    expect(applicationsSentence([legacyLab, pilot])).toBe("1 of 2 applications is ready. Legacy TLS lab needs the most work, at 40.");
  });

  it("shows the score's arithmetic in plain words, so nobody has to trust a bare number", () => {
    expect(scoreReason(legacyLab)).toEqual({
      who: "Its weakest server is tls-v1-0.badssl.com:1010: 2 problems to fix now and 1 to plan.",
      sum: "100 − (2 × 25) − (1 × 10) = 40 out of 100.",
    });
    expect(scoreReason(pilot)).toEqual({ who: "Every server passes every check.", sum: "100 out of 100." });
  });

  it("says so when the findings would take a server below 0", () => {
    const worst = { ...legacyLab, readiness: { ...legacyLab.readiness, score: 0, servers: [{ endpointId: "tls-v1-0.badssl.com:1010", scanned: true, score: 0, findings: { high: 5, medium: 0, low: 0 } }] } };
    expect(scoreReason(worst).sum).toBe("100 − (5 × 25) = −25, but never below 0, so 0 out of 100.");
  });

  it("explains a never-scanned server's 0", () => {
    const ghost = {
      ...pilot,
      readiness: {
        ...pilot.readiness,
        score: 0,
        grade: "not-ready" as const,
        weakestEndpoint: "mixed.badssl.com:443",
        servers: [{ endpointId: "mixed.badssl.com:443", scanned: false, score: 0, findings: { high: 0, medium: 0, low: 0 } }],
      },
    };
    expect(scoreReason(ghost)).toEqual({
      who: "mixed.badssl.com:443 has never been scanned.",
      sum: "A server nobody has checked counts as 0 out of 100.",
    });
  });
});
