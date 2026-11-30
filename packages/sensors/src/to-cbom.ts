import { CbomSchema, type Cbom, type Certificate, type CryptoAsset, type Dependency } from "@crypto-atlas/cbom";
import type { ProbeResult } from "./tls-probe.js";

// Who made this CBOM, written into its metadata
const TOOL = { type: "application", name: "crypto-atlas-tls-probe", version: "0.1.0" } as const;

export interface CbomOptions {
  serialNumber: string; // passed in (dependency injection again), so tests get the same output every time
  timestamp: string;
}

// Turn the probe's results, for any number of endpoints, into one CycloneDX 1.6 CBOM.
export function toCbom(results: ProbeResult[], { serialNumber, timestamp }: CbomOptions): Cbom {
  // Map keyed by bom-ref: if two endpoints show the same certificate, it becomes ONE component.
  // That's the dependency map at work: one certificate, many servers.
  const components = new Map<string, CryptoAsset>();
  const dependencies = new Map<string, Set<string>>(); // ref -> the refs it depends on

  const link = (from: string, to: string): void => {
    const set = dependencies.get(from) ?? new Set<string>();
    set.add(to);
    dependencies.set(from, set);
  };

  for (const result of results) {
    const { endpoint } = result;
    const endpointRef = `${endpoint.host}:${endpoint.port}`; // our endpoint id

    for (const certificate of result.certificates) {
      addCertificate(certificate, components, link);
    }

    // One protocol asset per TLS version the endpoint accepts, with the cipher it picked at that version
    for (const accepted of result.accepted) {
      const ref = `protocol:${endpointRef}:${accepted.version}`;
      const properties = [
        { name: "crypto-atlas:endpoint", value: endpointRef }, // so the API can rebuild the endpoint from the CBOM
        { name: "crypto-atlas:chainTrusted", value: String(result.chainTrusted) },
      ];
      if (accepted.keyExchangeGroup) {
        // CycloneDX has no field for a TLS key-exchange group, so it goes in a property
        properties.push({ name: "crypto-atlas:keyExchangeGroup", value: accepted.keyExchangeGroup });
      }
      components.set(ref, {
        type: "cryptographic-asset",
        "bom-ref": ref,
        name: `${accepted.version} at ${endpointRef}`,
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: {
            type: "tls",
            version: accepted.version.replace("TLSv", "") as "1.0" | "1.1" | "1.2" | "1.3", // "TLSv1.2" -> "1.2"
            cipherSuites: [{ name: accepted.cipherSuite }],
          },
        },
        properties,
      });
      // The link: this endpoint, at this version, presents these certificates
      for (const fingerprint of endpoint.certificateFingerprints) link(ref, `certificate:${fingerprint}`);
    }
  }

  // Check our own output against the schema before it leaves the sensor
  return CbomSchema.parse({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber,
    version: 1,
    metadata: { timestamp, tools: { components: [TOOL] } },
    components: [...components.values()],
    dependencies: [...dependencies].map(([ref, dependsOn]): Dependency => ({ ref, dependsOn: [...dependsOn] })),
  });
}

// A certificate becomes three assets: the certificate, its signature algorithm, and its public key.
function addCertificate(
  certificate: Certificate,
  components: Map<string, CryptoAsset>,
  link: (from: string, to: string) => void,
): void {
  const certificateRef = `certificate:${certificate.fingerprint}`; // the fingerprint is the id, as in the spec
  const algorithmRef = `algorithm:${certificate.signatureAlgorithm}`; // shared: ten certificates, one algorithm entry
  const keyRef = `public-key:${certificate.fingerprint}`;

  components.set(algorithmRef, {
    type: "cryptographic-asset",
    "bom-ref": algorithmRef,
    name: certificate.signatureAlgorithm,
    cryptoProperties: {
      assetType: "algorithm",
      algorithmProperties: { primitive: "signature", cryptoFunctions: ["sign", "verify"] },
    },
  });

  components.set(keyRef, {
    type: "cryptographic-asset",
    "bom-ref": keyRef,
    name: `${certificate.keyType}-${certificate.keySize} public key`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: { type: "public-key", size: certificate.keySize },
    },
    properties: [{ name: "crypto-atlas:keyType", value: certificate.keyType }],
  });

  components.set(certificateRef, {
    type: "cryptographic-asset",
    "bom-ref": certificateRef,
    name: certificate.subject,
    hashes: [{ alg: "SHA-256", content: certificate.fingerprint }], // the standard's place for a fingerprint
    cryptoProperties: {
      assetType: "certificate",
      certificateProperties: {
        subjectName: certificate.subject,
        notValidAfter: certificate.notAfter,
        signatureAlgorithmRef: algorithmRef,
        subjectPublicKeyRef: keyRef,
        certificateFormat: "X.509",
      },
    },
  });

  link(certificateRef, algorithmRef); // the certificate depends on its algorithm and its key
  link(certificateRef, keyRef);
}
