import { z } from "zod"; // zod: describe what valid data looks like, then check real data against it

// A SHA-256 fingerprint is 32 bytes, written as 64 hexadecimal characters (0-9 and a-f).
// It is a certificate's id, so the exact same rule must hold everywhere a fingerprint appears.
export const FingerprintSchema = z
  .string() //                                 it must be text
  .regex(/^[0-9a-f]{64}$/, {
    //                                         ^ start, [0-9a-f] one hex character, {64} exactly 64 of them, $ end
    error: "Fingerprint must be 64 lowercase hex characters (SHA-256)", // the message shown when the check fails
  });
// Lowercase only, on purpose: "AB12..." and "ab12..." would be the same fingerprint written two ways,
// and two spellings of one id would break correlation. The sensors lowercase it before sending.

export type Fingerprint = z.infer<typeof FingerprintSchema>; // the TypeScript type, taken from the schema (here: string)
