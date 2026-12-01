import { describe, expect, it } from "vitest";
import { parseNmapXml, type NmapTargetResult } from "./nmap-parser.js";
import { fixture } from "./fixtures.test-helper.js";

// Every test reads a REAL Nmap report from the 1 Dec 2026 scan, saved in test-fixtures/nmap/
const parse = (file: string): NmapTargetResult[] => parseNmapXml(fixture(`nmap/${file}`).toString("utf8"));

// Most tests expect one successful target; this unwraps it, and fails clearly if it isn't one
function ok(file: string) {
  const [first] = parse(file);
  if (first?.status !== "ok") throw new Error(`expected TLS data in ${file}, got ${JSON.stringify(first)}`);
  return first;
}

describe("parseNmapXml", () => {
  it("reads a server that only speaks TLS 1.0", () => {
    const { result } = ok("tls-v1-0.badssl.com_1010.xml");
    expect(result.endpoint.host).toBe("tls-v1-0.badssl.com");
    expect(result.endpoint.port).toBe(1010);
    expect(result.endpoint.tlsVersions).toEqual(["TLSv1.0"]);
    expect(result.sensor).toBe("nmap");
  });

  it("lists every cipher the server accepts, including the weak ones the probe couldn't see", () => {
    const { result } = ok("tls-v1-2.badssl.com_1012.xml");
    expect(result.endpoint.cipherSuites).toHaveLength(22);
    expect(result.endpoint.cipherSuites).toContain("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384");
    expect(result.endpoint.keyExchangeGroups).toContain("DH-1024"); // weak key exchange
  });

  it("names key-exchange groups the same way the probe does", () => {
    const { result } = ok("tls-v1-2.badssl.com_1012.xml");
    expect(result.endpoint.keyExchangeGroups).toContain("secp256r1"); // the probe's "prime256v1", normalised
  });

  it("finds the post-quantum group at TLS 1.3, and the weak 3DES warning at TLS 1.0", () => {
    const { result } = ok("pq.cloudflareresearch.com_443.xml");
    expect(result.endpoint.tlsVersions).toEqual(["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]);
    const tls13 = result.versions.find((v) => v.version === "TLSv1.3");
    expect(tls13?.keyExchangeGroups).toEqual(["X25519MLKEM768"]);
    expect(result.warnings?.some((w) => w.startsWith("TLSv1.0") && w.includes("SWEET32"))).toBe(true);
  });

  it("reports only what Nmap saw, even when the probe saw more (the ecc256 disagreement)", () => {
    const { result } = ok("ecc256.badssl.com_443.xml");
    expect(result.endpoint.tlsVersions).toEqual(["TLSv1.1"]); // the probe saw 1.0, 1.1 and 1.2
  });

  it("gives no certificates: ssl-enum-ciphers doesn't say which one", () => {
    const { result } = ok("tls-v1-2.badssl.com_1012.xml");
    expect(result.certificates).toEqual([]);
    expect(result.endpoint.certificateFingerprints).toEqual([]);
  });

  it("keeps the server software Nmap detected", () => {
    expect(ok("tls-v1-2.badssl.com_1012.xml").server).toBe("nginx 1.10.3");
  });

  it("says plainly when Nmap got no TLS data, instead of inventing a result", () => {
    const [first] = parse("rsa2048.badssl.com_443.xml");
    expect(first?.status).toBe("no-tls-data");
    if (first?.status === "no-tls-data") {
      expect(first.endpoint).toBe("rsa2048.badssl.com:443");
      expect(first.reason).toContain("tcpwrapped");
    }
  });

  it("refuses a file that isn't an Nmap report", () => {
    expect(() => parseNmapXml("<html><body>hello</body></html>")).toThrow("Not an Nmap XML report");
  });

  it("refuses an oversized file before reading it", () => {
    const huge = `<nmaprun>${"x".repeat(5 * 1024 * 1024)}</nmaprun>`;
    expect(() => parseNmapXml(huge)).toThrow("larger than 5 MB");
  });
});
