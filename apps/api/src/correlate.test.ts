import { describe, expect, it } from "vitest";
import { correlate, type CertificateRow, type LinkRow, type ObservationRow } from "./correlate.js";

// Small builders, so each test shows only what matters to it
function report(sensor: string, sourceId: string, day: number, overrides: Partial<ObservationRow> = {}): ObservationRow {
  return {
    endpointId: "ecc256.badssl.com:443",
    host: "ecc256.badssl.com",
    port: 443,
    sourceId,
    scannedAt: new Date(Date.UTC(2026, 10, day)), // day of November 2026
    sensor,
    tlsVersions: ["TLSv1.2"],
    cipherSuites: [],
    keyExchangeGroups: [],
    chainTrusted: sensor === "tls-probe" ? true : null, // only the probe can tell
    ...overrides,
  };
}
const FP = "c".repeat(64);
const cert: CertificateRow = {
  fingerprint: FP,
  subject: "CN=*.badssl.com",
  keyType: "EC",
  keySize: 256,
  signatureAlgorithm: "sha256WithRSAEncryption",
  notAfter: new Date("2027-01-01T00:00:00Z"),
};

describe("correlate", () => {
  it("makes one record per server, saying which sensor reported each fact", () => {
    const [server] = correlate([report("tls-probe", "s1", 30)], [], []);
    expect(server?.id).toBe("ecc256.badssl.com:443");
    expect(server?.tlsVersions).toEqual([{ value: "TLSv1.2", seenBy: [{ sensor: "tls-probe", sourceId: "s1", scannedAt: "2026-11-30T00:00:00.000Z" }] }]);
    expect(server?.disagreements).toEqual([]);
  });

  it("the real ecc256 case: keeps both reports, judges by the weakest, and flags the disagreement", () => {
    const probe = report("tls-probe", "probe-30-nov", 30, { tlsVersions: ["TLSv1.0", "TLSv1.1", "TLSv1.2"] });
    const nmap = report("nmap", "nmap-1-dec", 1, { tlsVersions: ["TLSv1.1"], scannedAt: new Date("2026-12-01T00:00:00Z") });
    const [server] = correlate([probe, nmap], [], []);

    // Weakest wins: the probe saw TLS 1.0 accepted, so the server accepts TLS 1.0, even though Nmap missed it
    expect(server?.tlsVersions.map((f) => f.value)).toEqual(["TLSv1.0", "TLSv1.1", "TLSv1.2"]);
    // Both sources kept: 1.1 was seen by both, 1.0 only by the probe
    expect(server?.tlsVersions.find((f) => f.value === "TLSv1.1")?.seenBy.map((e) => e.sensor)).toEqual(["nmap", "tls-probe"]);
    expect(server?.tlsVersions.find((f) => f.value === "TLSv1.0")?.seenBy.map((e) => e.sensor)).toEqual(["tls-probe"]);
    // ...and the disagreement is flagged, with what each sensor said
    expect(server?.disagreements).toEqual([
      { field: "tlsVersions", bySensor: { nmap: ["TLSv1.1"], "tls-probe": ["TLSv1.0", "TLSv1.1", "TLSv1.2"] } },
    ]);
  });

  it("uses only the latest scan from each sensor, so a fixed problem doesn't stay red", () => {
    const before = report("tls-probe", "old", 1, { tlsVersions: ["TLSv1.0", "TLSv1.2"] }); // 1 Nov: TLS 1.0 on
    const after = report("tls-probe", "new", 20, { tlsVersions: ["TLSv1.2"] }); // 20 Nov: TLS 1.0 turned off
    const [server] = correlate([after, before], [], []); // order in the input doesn't matter
    expect(server?.tlsVersions.map((f) => f.value)).toEqual(["TLSv1.2"]);
    expect(server?.reports.map((r) => r.sourceId)).toEqual(["new"]);
  });

  it("doesn't call different cipher lists a disagreement: the probe sees one, Nmap sees all", () => {
    const probe = report("tls-probe", "s1", 30, { cipherSuites: ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"] });
    const nmap = report("nmap", "s2", 30, { cipherSuites: ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"] });
    const [server] = correlate([probe, nmap], [], []);
    expect(server?.cipherSuites).toHaveLength(2);
    expect(server?.disagreements).toEqual([]);
  });

  it("judges trust by the weakest: one sensor saying untrusted makes it untrusted", () => {
    const a = report("tls-probe", "s1", 30, { chainTrusted: false });
    const b = report("nmap", "s2", 30); // null: Nmap can't tell, so it doesn't count either way
    expect(correlate([a, b], [], [])[0]?.chainTrusted).toBe(false);
    expect(correlate([b], [], [])[0]?.chainTrusted).toBeNull(); // nobody could tell
  });

  it("matches certificates on their fingerprint, and shows every other server using the same one", () => {
    const shop = report("tls-probe", "s1", 30, { endpointId: "shop.example.com:443", host: "shop.example.com" });
    const api = report("tls-probe", "s1", 30, { endpointId: "api.example.com:443", host: "api.example.com" });
    const links: LinkRow[] = [
      { endpointId: "shop.example.com:443", certificateFingerprint: FP, sourceId: "s1" },
      { endpointId: "api.example.com:443", certificateFingerprint: FP, sourceId: "s1" },
    ];
    const servers = correlate([shop, api], links, [cert]);
    const shopRecord = servers.find((s) => s.id === "shop.example.com:443");
    expect(shopRecord?.certificates.map((c) => c.fingerprint)).toEqual([FP]);
    expect(shopRecord?.certificates[0]?.alsoOn).toEqual(["api.example.com:443"]); // replace it once, both are fixed
  });

  it("ignores certificates from older scans, so a replaced certificate disappears", () => {
    const old = report("tls-probe", "old", 1);
    const now = report("tls-probe", "new", 20);
    const links: LinkRow[] = [{ endpointId: "ecc256.badssl.com:443", certificateFingerprint: FP, sourceId: "old" }];
    expect(correlate([old, now], links, [cert])[0]?.certificates).toEqual([]);
  });

  it("raises no flag when the sensors agree", () => {
    const probe = report("tls-probe", "s1", 30, { tlsVersions: ["TLSv1.2", "TLSv1.3"] });
    const nmap = report("nmap", "s2", 30, { tlsVersions: ["TLSv1.3", "TLSv1.2"] }); // same versions, other order
    const [server] = correlate([probe, nmap], [], []);
    expect(server?.disagreements).toEqual([]);
    expect(server?.tlsVersions.every((f) => f.seenBy.length === 2)).toBe(true); // both confirmed every version
  });

  it("flags a disagreement on trust too, and still judges by the weakest", () => {
    // Today only the probe checks trust; a future sensor that also does (say, a certificate manager) could disagree
    const probe = report("tls-probe", "s1", 30, { chainTrusted: true });
    const other = report("cert-manager", "s2", 30, { chainTrusted: false });
    const [server] = correlate([probe, other], [], []);
    expect(server?.chainTrusted).toBe(false);
    expect(server?.disagreements).toEqual([{ field: "chainTrusted", bySensor: { "cert-manager": ["false"], "tls-probe": ["true"] } }]);
  });
});

