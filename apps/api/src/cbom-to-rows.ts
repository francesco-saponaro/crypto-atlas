// Turns a CBOM (already checked by zod) into the rows our tables hold.
// Pure: no database, no network. Easy to test, and the database code stays short.
import { KeyTypeSchema, endpointId, normalizeGroup, type Cbom, type CryptoAsset } from "@crypto-atlas/cbom";

// The CBOM passed zod, but its contents don't fit together (a missing hash, a ref to nowhere...)
export class UnreadableCbomError extends Error {}

export interface ImportRows {
  source: { serialNumber: string; toolName: string; scannedAt: Date };
  endpoints: { id: string; host: string; port: number }[];
  certificates: {
    fingerprint: string;
    subject: string;
    keyType: string;
    keySize: number;
    signatureAlgorithm: string;
    notAfter: Date;
  }[];
  observations: {
    endpointId: string;
    sensor: string;
    tlsVersions: string[];
    cipherSuites: string[];
    keyExchangeGroups: string[];
    chainTrusted: boolean | null;
  }[];
  links: { endpointId: string; certificateFingerprint: string }[];
}

// Our extra data lives in "properties": read one, or all values with that name
const property = (asset: CryptoAsset, name: string) => asset.properties?.find((p) => p.name === name)?.value;
const properties = (asset: CryptoAsset, name: string) =>
  (asset.properties ?? []).filter((p) => p.name === name).map((p) => p.value);

// "Shop.Example.com:443" -> the clean id "shop.example.com:443", checked by endpointId()
function readEndpoint(text: string): { id: string; host: string; port: number } {
  const colon = text.lastIndexOf(":");
  const host = text.slice(0, colon);
  const port = Number(text.slice(colon + 1));
  const id = endpointId(host, port); // throws on a bad host or port
  return { id, host: id.slice(0, id.lastIndexOf(":")), port };
}

export function cbomToRows(cbom: Cbom): ImportRows {
  const byRef = new Map(cbom.components.map((c) => [c["bom-ref"], c]));
  const fail = (message: string): never => {
    throw new UnreadableCbomError(message);
  };

  // ── certificates ──
  const certificates: ImportRows["certificates"] = [];
  const fingerprintOf = new Map<string, string>(); // bom-ref -> fingerprint
  for (const asset of cbom.components) {
    if (asset.cryptoProperties.assetType !== "certificate") continue;
    const details = asset.cryptoProperties.certificateProperties;
    const fingerprint = asset.hashes?.[0]?.content ?? fail(`certificate ${asset["bom-ref"]} has no SHA-256 hash`);
    // The algorithm and the public key are separate assets that the certificate points at
    const algorithm = byRef.get(details.signatureAlgorithmRef) ?? fail(`certificate ${asset["bom-ref"]}: unknown algorithm ref`);
    const key = byRef.get(details.subjectPublicKeyRef);
    if (key?.cryptoProperties.assetType !== "related-crypto-material") fail(`certificate ${asset["bom-ref"]}: unknown public key ref`);
    const keyType = KeyTypeSchema.safeParse(key && property(key, "crypto-atlas:keyType"));
    if (!keyType.success) fail(`certificate ${asset["bom-ref"]}: public key has no valid crypto-atlas:keyType`);
    const keySize = key?.cryptoProperties.assetType === "related-crypto-material" ? key.cryptoProperties.relatedCryptoMaterialProperties.size : 0;

    fingerprintOf.set(asset["bom-ref"], fingerprint);
    certificates.push({
      fingerprint,
      subject: details.subjectName,
      keyType: keyType.data ?? "",
      keySize,
      signatureAlgorithm: algorithm.name,
      notAfter: new Date(details.notValidAfter),
    });
  }

  // ── what each sensor saw at each endpoint ──
  // A CBOM has one protocol asset per TLS version; the table has one row per endpoint and sensor. Group them.
  const observations = new Map<string, ImportRows["observations"][number]>();
  const endpoints = new Map<string, ImportRows["endpoints"][number]>();
  const endpointOfRef = new Map<string, string>(); // protocol bom-ref -> endpoint id
  for (const asset of cbom.components) {
    if (asset.cryptoProperties.assetType !== "protocol") continue;
    const endpoint = readEndpoint(property(asset, "crypto-atlas:endpoint") ?? fail(`${asset["bom-ref"]} has no crypto-atlas:endpoint`));
    const sensor = property(asset, "crypto-atlas:sensor") ?? fail(`${asset["bom-ref"]} has no crypto-atlas:sensor`);
    endpoints.set(endpoint.id, endpoint);
    endpointOfRef.set(asset["bom-ref"], endpoint.id);

    const key = `${endpoint.id}|${sensor}`;
    const row = observations.get(key) ?? {
      endpointId: endpoint.id,
      sensor,
      tlsVersions: [],
      cipherSuites: [],
      keyExchangeGroups: [],
      chainTrusted: null,
    };
    const protocol = asset.cryptoProperties.protocolProperties;
    row.tlsVersions = [...new Set([...row.tlsVersions, `TLSv${protocol.version}`])];
    row.cipherSuites = [...new Set([...row.cipherSuites, ...protocol.cipherSuites.map((c) => c.name)])];
    // Normalised again on the way in, so a CBOM from any tool ("prime256v1", "secp256r1") stores one spelling
    const groups = properties(asset, "crypto-atlas:keyExchangeGroup").flatMap((g) => normalizeGroup(g) ?? []);
    row.keyExchangeGroups = [...new Set([...row.keyExchangeGroups, ...groups])];
    const trusted = property(asset, "crypto-atlas:chainTrusted");
    if (trusted !== undefined) row.chainTrusted = trusted === "true";
    observations.set(key, row);
  }

  // ── links: "this endpoint presents this certificate" ──
  const links = new Map<string, ImportRows["links"][number]>();
  for (const dependency of cbom.dependencies) {
    const endpoint = endpointOfRef.get(dependency.ref);
    if (!endpoint) continue; // not a protocol -> certificate link (e.g. certificate -> its algorithm)
    for (const target of dependency.dependsOn) {
      if (!target.startsWith("certificate:")) continue;
      // Not found in the CBOM? Keep the fingerprint from the ref anyway: the database's foreign key will refuse
      // a link to a certificate that doesn't exist, and the whole upload is rolled back.
      const fingerprint = fingerprintOf.get(target) ?? target.slice("certificate:".length);
      links.set(`${endpoint}|${fingerprint}`, { endpointId: endpoint, certificateFingerprint: fingerprint });
    }
  }

  return {
    source: {
      serialNumber: cbom.serialNumber,
      toolName: cbom.metadata.tools.components[0]?.name ?? "unknown",
      scannedAt: new Date(cbom.metadata.timestamp),
    },
    endpoints: [...endpoints.values()],
    certificates,
    observations: [...observations.values()],
    links: [...links.values()],
  };
}
