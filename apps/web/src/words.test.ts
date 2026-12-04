import { describe, expect, it } from "vitest";
import type { LocatedFinding } from "./api";
import { countBySeverity, countWords, groupProblems, verdict } from "./words";

const probe = { sensor: "tls-probe", sourceId: "p", scannedAt: "2026-11-30T00:00:00.000Z" };
const f = (endpointId: string, rule: LocatedFinding["rule"], severity: LocatedFinding["severity"], title: string, certificateFingerprint?: string): LocatedFinding => ({
  endpointId,
  rule,
  severity,
  title,
  detail: "",
  evidence: [probe],
  ...(certificateFingerprint ? { certificateFingerprint } : {}),
});

describe("plain words for counts and status", () => {
  it("says how many problems there are in words, not severities", () => {
    expect(countWords({ high: 2, medium: 1, low: 0 })).toBe("2 to fix now, 1 to plan");
    expect(countWords({ high: 0, medium: 0, low: 0 })).toBe("Nothing to fix");
  });

  it("gives each server one word from its worst problem", () => {
    expect(verdict([f("a:443", "weak-tls-version", "high", "TLSv1.0 is accepted")]).label).toBe("Unsafe");
    expect(verdict([f("a:443", "short-rsa-key", "medium", "RSA key of 2048 bits")]).label).toBe("Needs work");
    expect(verdict([]).label).toBe("OK");
  });

  it("counts by severity", () => {
    expect(countBySeverity([f("a:443", "weak-tls-version", "high", "x"), f("a:443", "short-rsa-key", "medium", "y")])).toEqual({ high: 1, medium: 1, low: 0 });
  });
});

describe("groupProblems: each kind of problem once, with every server that has it", () => {
  const findings = [
    f("tls-v1-0.badssl.com:1010", "weak-tls-version", "high", "TLSv1.0 is accepted"),
    f("ecc256.badssl.com:443", "weak-tls-version", "high", "TLSv1.0 is accepted"),
    f("ecc256.badssl.com:443", "weak-tls-version", "high", "TLSv1.1 is accepted"),
    f("expired.badssl.com:443", "certificate-expiry", "high", "Certificate has expired", "a".repeat(64)),
    f("ecc256.badssl.com:443", "certificate-expiry", "medium", "Certificate expires in 24 days", "b".repeat(64)),
    f("ecc256.badssl.com:443", "no-post-quantum-key-exchange", "medium", "No post-quantum key exchange"),
  ];

  it("groups TLS problems by version, and names them plainly", () => {
    const groups = groupProblems(findings);
    const tls10 = groups.find((g) => g.title === "TLS 1.0 is still accepted");
    expect(tls10?.servers).toEqual(["ecc256.badssl.com:443", "tls-v1-0.badssl.com:1010"]);
    expect(groups.some((g) => g.title === "TLS 1.1 is still accepted")).toBe(true);
  });

  it("keeps expired certificates apart from ones expiring soon", () => {
    const titles = groupProblems(findings).map((g) => g.title);
    expect(titles).toContain("Expired certificate");
    expect(titles).toContain("Certificate expires within 30 days");
  });

  it("puts fix-now first, then the problems on the most servers", () => {
    const groups = groupProblems(findings);
    expect(groups[0]?.title).toBe("TLS 1.0 is still accepted"); // fix now, on 2 servers
    expect(groups.at(-1)?.severity).toBe("medium");
  });

  it("explains every kind of problem: why it matters and what to do", () => {
    for (const g of groupProblems(findings)) {
      expect(g.why.length).toBeGreaterThan(20);
      expect(g.todo.length).toBeGreaterThan(10);
    }
  });
});
