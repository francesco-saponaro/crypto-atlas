import { describe, expect, it } from "vitest";
import type { Finding, Severity } from "./policy.js";
import { applicationReadiness, grade, serverScore, worstFirst, type LocatedFinding } from "./readiness.js";

const finding = (severity: Severity, rule: Finding["rule"] = "weak-tls-version"): Finding => ({
  rule,
  severity,
  title: "",
  detail: "",
  evidence: [],
});
const at = (endpointId: string, severity: Severity, rule: Finding["rule"] = "weak-tls-version"): LocatedFinding => ({ ...finding(severity, rule), endpointId });

describe("worstFirst", () => {
  it("puts high before medium before low, whatever order they arrive in", () => {
    const sorted = worstFirst([at("a.com:443", "low"), at("a.com:443", "high"), at("a.com:443", "medium")]);
    expect(sorted.map((f) => f.severity)).toEqual(["high", "medium", "low"]);
  });

  it("within the same severity, puts the server with more problems first", () => {
    const sorted = worstFirst([at("calm.com:443", "high"), at("busy.com:443", "high"), at("busy.com:443", "medium")]);
    expect(sorted.map((f) => f.endpointId)).toEqual(["busy.com:443", "calm.com:443", "busy.com:443"]);
  });
});

describe("the readiness score", () => {
  it("starts at 100 and loses 25 per high, 10 per medium", () => {
    expect(serverScore([])).toBe(100);
    expect(serverScore([finding("high"), finding("medium")])).toBe(65);
  });

  it("never goes below 0", () => {
    expect(serverScore(Array.from({ length: 6 }, () => finding("high")))).toBe(0);
  });

  it("grades 90+ ready, 60+ at risk, below that not ready", () => {
    expect([grade(100), grade(90), grade(89), grade(60), grade(59)]).toEqual(["ready", "ready", "at-risk", "at-risk", "not-ready"]);
  });

  it("scores an application by its WEAKEST server", () => {
    const byServer = new Map<string, Finding[]>([
      ["shop.example.com:443", []], // perfect
      ["api.shop.example.com:443", [finding("high")]], // TLS 1.0 still on
    ]);
    const shop = applicationReadiness(["shop.example.com:443", "api.shop.example.com:443"], byServer);
    expect(shop.score).toBe(75);
    expect(shop.grade).toBe("at-risk");
    expect(shop.weakestEndpoint).toBe("api.shop.example.com:443");
  });

  it("counts a server that was never scanned as 0: unknown is not safe", () => {
    const shop = applicationReadiness(["shop.example.com:443", "new.example.com:443"], new Map([["shop.example.com:443", []]]));
    expect(shop.score).toBe(0);
    expect(shop.servers.find((s) => s.endpointId === "new.example.com:443")?.scanned).toBe(false);
  });

  it("lists the application's findings worst first, each with its server", () => {
    const byServer = new Map<string, Finding[]>([
      ["a.com:443", [finding("medium", "short-rsa-key")]],
      ["b.com:443", [finding("high")]],
    ]);
    const app = applicationReadiness(["a.com:443", "b.com:443"], byServer);
    expect(app.findings.map((f) => `${f.endpointId} ${f.severity}`)).toEqual(["b.com:443 high", "a.com:443 medium"]);
  });
});
