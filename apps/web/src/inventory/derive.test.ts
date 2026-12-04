import { describe, expect, it } from "vitest";
import { certificatesFrom, disagreementSentence, scannedBy, expiryWords, matches, quantumSafe, reportsBySensor, subjectName, summarise, tlsCells, tlsSummary } from "./derive";
import { ecc256, pq } from "./fixtures.test-helper";

describe("tlsCells: the TLS strip", () => {
  it("marks deprecated versions, and hatches what only one sensor saw (the real ecc256 disagreement)", () => {
    const cells = tlsCells(ecc256);
    expect(cells.map((c) => c.label)).toEqual(["1.0", "1.1", "1.2", "1.3"]);
    expect(cells[0]).toMatchObject({ accepted: true, weak: true, partial: true, seenBy: ["tls-probe"] });
    expect(cells[1]).toMatchObject({ accepted: true, weak: true, partial: false }); // both sensors saw 1.1
    expect(cells[2]).toMatchObject({ accepted: true, weak: false, partial: true });
    expect(cells[3]).toMatchObject({ accepted: false, partial: false });
  });

  it("adds an SSLv3 cell only when a server accepts it", () => {
    const old = { ...pq, tlsVersions: [{ value: "SSLv3", seenBy: pq.reports }] };
    expect(tlsCells(old)[0]).toMatchObject({ label: "SSL 3", weak: true });
    expect(tlsCells(pq)).toHaveLength(4);
  });
});

describe("reportsBySensor: the evidence panel", () => {
  it("splits the combined record back into what each sensor saw", () => {
    const [nmap, probe] = reportsBySensor(ecc256);
    expect(nmap).toMatchObject({ sensor: "nmap", tlsVersions: ["TLSv1.1"] });
    expect(probe).toMatchObject({ sensor: "tls-probe", tlsVersions: ["TLSv1.0", "TLSv1.1", "TLSv1.2"] });
  });
});

describe("certificatesFrom", () => {
  it("lists a certificate once even when two servers present it, with both servers", () => {
    const shared = certificatesFrom([ecc256, pq]).find((c) => c.subject.includes("YE1"));
    expect(shared?.servers).toEqual(["ecc256.badssl.com:443", "pq.cloudflareresearch.com:443"]);
  });

  it("puts the certificate that expires soonest first", () => {
    expect(certificatesFrom([ecc256, pq]).map((c) => subjectName(c.subject))).toEqual(["*.badssl.com", "YE1"]);
  });
});

describe("subjectName", () => {
  it("shows the common name of the real subjects the probe found", () => {
    expect(subjectName("C=US\nO=Let's Encrypt\nCN=YE1")).toBe("YE1");
    expect(subjectName("OU=Domain Control Validated\nOU=PositiveSSL Wildcard\nCN=*.badssl.com")).toBe("*.badssl.com");
    expect(subjectName("C=US\nO=Google Trust Services")).toBe("Google Trust Services");
  });
});

describe("summarise: the line under the title", () => {
  it("counts servers on deprecated TLS and servers where the sensors disagree", () => {
    expect(summarise([ecc256, pq])).toMatchObject({ servers: 2, weakTls: 1, disagreements: 1, latestScan: "2026-12-01T15:28:35.000Z" });
  });
});

describe("small helpers", () => {
  const now = new Date("2026-12-03T00:00:00Z");
  it("says how long a certificate has left, or how long ago it expired", () => {
    expect(expiryWords("2026-12-28T23:59:59.000Z", now)).toBe("In 25 days");
    expect(expiryWords("2015-04-12T23:59:59.000Z", now)).toMatch(/^Expired \d+ days ago$/);
  });

  it("matches every word typed, in any field, ignoring case", () => {
    expect(matches(["ecc256.badssl.com:443", "secp256r1"], "ECC256 secp")).toBe(true);
    expect(matches(["ecc256.badssl.com:443"], "ecc256 mlkem")).toBe(false);
  });
});

describe("plain summaries", () => {
  it("lists the accepted TLS versions, the outdated ones, and the ones only one scanner saw", () => {
    expect(tlsSummary(ecc256)).toEqual({
      accepted: ["1.0", "1.1", "1.2"],
      outdated: ["1.0", "1.1"],
      disputed: [
        { version: "1.0", seenBy: ["tls-probe"] },
        { version: "1.2", seenBy: ["tls-probe"] },
      ],
    });
  });

  it("says in one sentence where the scanners disagree (the real ecc256 case)", () => {
    expect(disagreementSentence(ecc256)).toBe("The TLS probe found that this server accepts TLS 1.0 and TLS 1.2. Nmap didn't report them.");
    expect(disagreementSentence(pq)).toBeNull();
  });

  it("knows which servers are protected against quantum computers", () => {
    expect(quantumSafe(pq)).toBe(true);
    expect(quantumSafe(ecc256)).toBe(false);
  });
});

describe("scannedBy: which scanners have results for a server", () => {
  // like rsa2048 and expired on 1 Dec: Nmap ran, but returned no TLS results for them
  const probeOnly = { ...pq, id: "rsa2048.badssl.com:443", reports: pq.reports.filter((r) => r.sensor === "tls-probe") };

  it("names both scanners when both have results", () => {
    expect(scannedBy(ecc256, [ecc256, probeOnly])).toEqual({ words: "TLS probe and Nmap", missing: [] });
  });

  it("says which scanner has nothing, and when that scanner last ran on the other servers", () => {
    expect(scannedBy(probeOnly, [ecc256, probeOnly])).toEqual({
      words: "TLS probe only",
      missing: [{ sensor: "nmap", lastScan: "2026-12-01T15:28:35.000Z" }],
    });
  });
});
