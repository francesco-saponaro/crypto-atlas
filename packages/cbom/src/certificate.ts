import { z } from "zod";
import { FingerprintSchema } from "./fingerprint.js"; // reuse the one fingerprint rule; .js because of Node's module rules

// The kinds of key we will actually meet on the servers we scan.
// A closed list: anything else is rejected rather than stored as a value nobody's rules know about.
export const KeyTypeSchema = z.enum(["RSA", "EC", "Ed25519"]);

// A certificate: the ID card a server shows to prove who it is.
export const CertificateSchema = z.strictObject({
  // strictObject: a field we don't know (e.g. "hacked": true) makes the whole thing invalid,
  // instead of being stored silently. Sensor output is untrusted.

  fingerprint: FingerprintSchema, // the certificate's id: the same certificate always gives the same fingerprint

  subject: z.string().min(1).max(1024), // who the card says it belongs to, e.g. "shop.example.com";
  //                                       min 1: never empty; max 1024: a size limit, so nobody can send a huge string

  keyType: KeyTypeSchema, // what the card's security is made of: RSA, EC or Ed25519

  keySize: z.number().int().min(1).max(16384), // key size in bits, e.g. 2048; a whole number;
  //                                              16384 is far above any real key, so anything bigger is a bad report

  signatureAlgorithm: z.string().min(1).max(128), // the stamp that proves the card is genuine, e.g. "sha256WithRSAEncryption"

  notAfter: z.iso.datetime(), // the expiry date, as an ISO date-time like "2027-03-01T00:00:00Z"
});

export type Certificate = z.infer<typeof CertificateSchema>; // the TypeScript type, made from the schema for free
