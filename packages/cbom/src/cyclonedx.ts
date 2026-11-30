import { z } from "zod";

// The part of CycloneDX 1.6 that Crypto Atlas produces and reads. Not the whole standard: only what we use,
// with every field name taken from the CycloneDX 1.6 specification (rule 9 in AGENTS.md: don't invent fields).
// Our own extra data goes in "properties", the place the standard provides for it, with names starting "crypto-atlas:".

const Ref = z.string().min(1).max(200); // a bom-ref: an id that one part of the CBOM uses to point at another

// A named extra value, e.g. { name: "crypto-atlas:endpoint", value: "shop.example.com:443" }
export const PropertySchema = z.strictObject({
  name: z.string().min(1).max(100),
  value: z.string().max(500),
});

// A certificate, the way CycloneDX describes one
const CertificatePropertiesSchema = z.strictObject({
  subjectName: z.string().min(1).max(1024),
  notValidAfter: z.iso.datetime(),
  signatureAlgorithmRef: Ref, // points at an "algorithm" asset
  subjectPublicKeyRef: Ref, // points at a "related-crypto-material" asset (the public key)
  certificateFormat: z.literal("X.509"),
});

// An algorithm, e.g. the one that signed a certificate
const AlgorithmPropertiesSchema = z.strictObject({
  primitive: z.enum(["signature"]), // the only kind we produce so far
  cryptoFunctions: z.array(z.enum(["sign", "verify"])).max(2),
});

// Key material related to an asset: for us, a certificate's public key
const RelatedCryptoMaterialPropertiesSchema = z.strictObject({
  type: z.literal("public-key"),
  size: z.number().int().min(1).max(16384), // bits
});

// A protocol in use: for us, one TLS version that an endpoint accepts
const ProtocolPropertiesSchema = z.strictObject({
  type: z.literal("tls"),
  version: z.enum(["1.0", "1.1", "1.2", "1.3"]), // CycloneDX writes TLS versions as plain numbers
  cipherSuites: z.array(z.strictObject({ name: z.string().min(1).max(128) })).max(200),
});

// cryptoProperties: assetType says which kind of asset this is, and only that kind's details may follow.
// A discriminated union: zod reads assetType first, then checks the rest against the matching shape.
const CryptoPropertiesSchema = z.discriminatedUnion("assetType", [
  z.strictObject({ assetType: z.literal("certificate"), certificateProperties: CertificatePropertiesSchema }),
  z.strictObject({ assetType: z.literal("algorithm"), algorithmProperties: AlgorithmPropertiesSchema }),
  z.strictObject({
    assetType: z.literal("related-crypto-material"),
    relatedCryptoMaterialProperties: RelatedCryptoMaterialPropertiesSchema,
  }),
  z.strictObject({ assetType: z.literal("protocol"), protocolProperties: ProtocolPropertiesSchema }),
]);

// One entry in the CBOM's list of components
export const CryptoAssetSchema = z.strictObject({
  type: z.literal("cryptographic-asset"),
  "bom-ref": Ref, // this asset's id inside the CBOM (the quotes are needed because of the dash)
  name: z.string().min(1).max(300),
  hashes: z.array(z.strictObject({ alg: z.literal("SHA-256"), content: z.string().regex(/^[0-9a-f]{64}$/) })).max(1).optional(),
  cryptoProperties: CryptoPropertiesSchema,
  properties: z.array(PropertySchema).max(20).optional(),
});

// "This depends on that": how CycloneDX writes links. Our dependency map lives here.
export const DependencySchema = z.strictObject({
  ref: Ref,
  dependsOn: z.array(Ref).max(50),
});

// The whole document
export const CbomSchema = z.strictObject({
  bomFormat: z.literal("CycloneDX"),
  specVersion: z.literal("1.6"),
  serialNumber: z.string().regex(/^urn:uuid:[0-9a-f-]{36}$/), // a unique id for this CBOM
  version: z.number().int().min(1),
  metadata: z.strictObject({
    timestamp: z.iso.datetime(), // when it was made
    tools: z.strictObject({
      components: z.array(z.strictObject({ type: z.literal("application"), name: z.string(), version: z.string() })).max(5),
    }),
  }),
  components: z.array(CryptoAssetSchema).max(5000), // a size limit, so one upload can't flood the database
  dependencies: z.array(DependencySchema).max(5000),
});

export type Cbom = z.infer<typeof CbomSchema>;
export type CryptoAsset = z.infer<typeof CryptoAssetSchema>;
export type Dependency = z.infer<typeof DependencySchema>;
