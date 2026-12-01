import { describe, expect, it } from "vitest";
import { CbomSchema } from "@crypto-atlas/cbom";
import { certificateFromDer } from "./certificate-details.js";
import { fixtureDer } from "./fixtures.test-helper.js";
import { toCbom } from "./to-cbom.js";
import type { SensorResult } from "./sensor-result.js";

// Fixed id and time, so the output is the same on every run
const options = { serialNumber: "urn:uuid:00000000-0000-4000-8000-000000000000", timestamp: "2026-11-30T12:00:00Z" };

const certificate = certificateFromDer(fixtureDer("rsa-sha256.crt"));

// A probe result built by hand: no network needed to test the translation
function resultFor(host: string): SensorResult {
  return {
    sensor: "tls-probe",
    endpoint: {
      host,
      port: 443,
      tlsVersions: ["TLSv1.2", "TLSv1.3"],
      cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"],
      keyExchangeGroups: ["X25519", "X25519MLKEM768"],
      certificateFingerprints: [certificate.fingerprint],
    },
    versions: [
      { version: "TLSv1.2", cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"], keyExchangeGroups: ["X25519"] },
      { version: "TLSv1.3", cipherSuites: ["TLS_AES_128_GCM_SHA256"], keyExchangeGroups: ["X25519MLKEM768"] },
    ],
    certificates: [certificate],
    chainTrusted: false,
  };
}

describe("toCbom", () => {
  it("produces a CycloneDX 1.6 document that passes our schema", () => {
    const cbom = toCbom([resultFor("shop.example.com")], options);
    expect(CbomSchema.safeParse(cbom).success).toBe(true);
    expect(cbom.specVersion).toBe("1.6");
  });

  it("writes one protocol asset per accepted TLS version, with its cipher and key exchange", () => {
    const cbom = toCbom([resultFor("shop.example.com")], options);
    const tls13 = cbom.components.find((c) => c["bom-ref"] === "protocol:shop.example.com:443:TLSv1.3:tls-probe");
    expect(tls13?.cryptoProperties).toEqual({
      assetType: "protocol",
      protocolProperties: { type: "tls", version: "1.3", cipherSuites: [{ name: "TLS_AES_128_GCM_SHA256" }] },
    });
    expect(tls13?.properties).toContainEqual({ name: "crypto-atlas:keyExchangeGroup", value: "X25519MLKEM768" });
  });

  it("writes the certificate with its fingerprint, algorithm and key", () => {
    const cbom = toCbom([resultFor("shop.example.com")], options);
    const cert = cbom.components.find((c) => c["bom-ref"] === `certificate:${certificate.fingerprint}`);
    expect(cert?.hashes).toEqual([{ alg: "SHA-256", content: certificate.fingerprint }]);
    const names = cbom.components.map((c) => c.name);
    expect(names).toContain("sha256WithRSAEncryption");
    expect(names).toContain("RSA-2048 public key");
  });

  it("links each endpoint version to its certificate in the dependencies", () => {
    const cbom = toCbom([resultFor("shop.example.com")], options);
    const link = cbom.dependencies.find((d) => d.ref === "protocol:shop.example.com:443:TLSv1.3:tls-probe");
    expect(link?.dependsOn).toEqual([`certificate:${certificate.fingerprint}`]);
  });

  it("writes a certificate shared by two endpoints ONCE, linked to both", () => {
    const cbom = toCbom([resultFor("shop.example.com"), resultFor("api.shop.example.com")], options);
    const certs = cbom.components.filter((c) => c.cryptoProperties.assetType === "certificate");
    expect(certs).toHaveLength(1); // one certificate...
    const users = cbom.dependencies.filter((d) => d.dependsOn.includes(`certificate:${certificate.fingerprint}`));
    expect(users).toHaveLength(4); // ...used by 2 endpoints x 2 versions: the dependency map
  });

  it("produces exactly the same document for the same input", () => {
    expect(toCbom([resultFor("shop.example.com")], options)).toEqual(toCbom([resultFor("shop.example.com")], options));
  });

  it("keeps the probe's and Nmap's reports on the same endpoint side by side, as evidence", () => {
    const nmap: SensorResult = { ...resultFor("shop.example.com"), sensor: "nmap", certificates: [] };
    const cbom = toCbom([resultFor("shop.example.com"), nmap], options);
    const refs = cbom.components.map((c) => c["bom-ref"]);
    expect(refs).toContain("protocol:shop.example.com:443:TLSv1.3:tls-probe");
    expect(refs).toContain("protocol:shop.example.com:443:TLSv1.3:nmap");
  });
});
