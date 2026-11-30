import { X509Certificate } from "node:crypto"; // Node's built-in certificate reader
import { CertificateSchema, type Certificate } from "@crypto-atlas/cbom"; // our shared shape and its checks
import { signatureAlgorithm } from "./signature-algorithm.js";

// The size of each elliptic curve we expect, in bits. An EC key's strength comes from its curve.
const CURVE_BITS: Record<string, number> = {
  prime256v1: 256, // also called P-256
  secp384r1: 384, // P-384
  secp521r1: 521, // P-521
};

// Certificate bytes (DER) in, one checked Certificate out.
export function certificateFromDer(der: Buffer): Certificate {
  const x509 = new X509Certificate(der); // throws if the bytes aren't a certificate
  const key = x509.publicKey; // the certificate's public key
  const details = key.asymmetricKeyDetails ?? {}; // size information, depending on the key type

  let keyType: Certificate["keyType"];
  let keySize: number;
  switch (key.asymmetricKeyType) {
    case "rsa":
    case "rsa-pss": // RSA with a newer padding: still an RSA key
      keyType = "RSA";
      keySize = details.modulusLength ?? 0; // an RSA key's size is its modulus length in bits
      break;
    case "ec":
      keyType = "EC";
      keySize = CURVE_BITS[details.namedCurve ?? ""] ?? 0;
      break;
    case "ed25519":
      keyType = "Ed25519";
      keySize = 256; // Ed25519 keys are always 256 bits
      break;
    default:
      // A key type our rules don't know: fail loudly rather than store something wrong
      throw new Error(`Unsupported key type: ${String(key.asymmetricKeyType)}`);
  }

  // Build the result, then check it against the shared schema before anyone else sees it.
  // If this probe ever produces bad data, it fails here, not later in the database.
  return CertificateSchema.parse({
    fingerprint: x509.fingerprint256.replaceAll(":", "").toLowerCase(), // "AB:CD:..." -> "abcd...", our id format
    subject: x509.subject.trim(), // e.g. "CN=shop.example.com"
    keyType,
    keySize,
    signatureAlgorithm: signatureAlgorithm(der),
    notAfter: new Date(x509.validTo).toISOString(), // the expiry, as an ISO date-time
  });
}
