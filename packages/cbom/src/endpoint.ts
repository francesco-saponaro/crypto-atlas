import { z } from "zod";
import { FingerprintSchema } from "./fingerprint.js";

// The editions of the TLS rules a server can speak, oldest to newest.
// SSLv3, TLSv1.0 and TLSv1.1 are broken; we must be able to record them, or we couldn't report them as weak.
export const TlsVersionSchema = z.enum(["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]);

// An endpoint: a server you connect to securely, like a shop's front door.
export const EndpointSchema = z.strictObject({
  // strictObject again: unknown fields are rejected, not stored.

  host: z.string().min(1).max(253), // the street address, e.g. "shop.example.com"; 253 characters is the DNS maximum

  port: z.number().int().min(1).max(65535), // the door number; the same rule as endpointId: a whole number from 1 to 65535

  tlsVersions: z.array(TlsVersionSchema).min(1).max(5), // which editions it accepts; at least one,
  //                                                       because a server that speaks no TLS isn't an endpoint for us;
  //                                                       at most 5, because only 5 exist

  cipherSuites: z.array(z.string().min(1).max(128)).max(200), // the locks it offers, e.g. "TLS_AES_128_GCM_SHA256";
  //                                                             max 200: a size limit, real servers offer far fewer

  keyExchangeGroups: z.array(z.string().min(1).max(64)).max(50), // how it agrees on keys, e.g. "X25519MLKEM768" (post-quantum)

  certificateFingerprints: z.array(FingerprintSchema).max(20), // the link: "this endpoint presents these certificates";
  //                                                              a chain is usually 2-4 certificates, so 20 is generous
});

export type Endpoint = z.infer<typeof EndpointSchema>;
export type TlsVersion = z.infer<typeof TlsVersionSchema>;
