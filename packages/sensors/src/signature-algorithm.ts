// Reads which algorithm signed a certificate, straight from the certificate's bytes.
// Node's X509Certificate doesn't give us this on every Node version, and adding a whole library for one field
// isn't worth it, so we read the few bytes we need ourselves.

// A certificate is stored in DER: a tree of "TLV" blocks. Each block is a Tag (what kind of thing),
// a Length (how many bytes), then the Value. The outside of every certificate looks like this:
//
//   SEQUENCE {                        <- the certificate
//     SEQUENCE { ... }                <- the "to be signed" part: subject, key, dates...
//     SEQUENCE { OID, ... }           <- the signature algorithm: this OID is what we want
//     BIT STRING                      <- the signature itself
//   }

const SEQUENCE = 0x30; // the tag byte for a SEQUENCE
const OBJECT_IDENTIFIER = 0x06; // the tag byte for an OID, a dotted number that names an algorithm

interface Tlv {
  tag: number; // what kind of block this is
  start: number; // where its value starts
  end: number; // where its value ends (where the next block starts)
}

// Read one TLV block that begins at `offset`.
function readTlv(der: Buffer, offset: number): Tlv {
  const tag = der.readUInt8(offset); // readUInt8 throws if we run past the end, so a broken certificate can't trick us
  let length = der.readUInt8(offset + 1);
  let position = offset + 2;
  if (length & 0x80) {
    // Long form: the low 7 bits say how many of the next bytes hold the real length
    const lengthBytes = length & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 4) throw new Error("Unsupported DER length"); // guardrail: no absurd sizes
    length = 0;
    for (let i = 0; i < lengthBytes; i++) {
      length = length * 256 + der.readUInt8(position);
      position++;
    }
  }
  const end = position + length;
  if (end > der.length) throw new Error("DER block runs past the end of the certificate"); // never read outside the data
  return { tag, start: position, end };
}

// Turn an OID's bytes into its dotted form, e.g. 1.2.840.113549.1.1.11
function decodeOid(bytes: Buffer): string {
  const first = bytes.readUInt8(0);
  const parts = [Math.floor(first / 40), first % 40]; // the first byte packs the first two numbers together
  let value = 0;
  for (let i = 1; i < bytes.length; i++) {
    const byte = bytes.readUInt8(i);
    value = value * 128 + (byte & 0x7f); // each byte carries 7 bits of the number
    if (!(byte & 0x80)) {
      // the top bit is 0 on the last byte of each number
      parts.push(value);
      value = 0;
    }
  }
  return parts.join(".");
}

// The signature algorithms we expect to meet, by OID. Anything else is reported by its OID, so nothing is hidden.
const NAMES: Record<string, string> = {
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption", // broken
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption", // broken: SHA-1 signatures can be forged
  "1.2.840.113549.1.1.10": "rsassaPss",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1", // broken
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.3.101.112": "Ed25519",
};

// The public function: certificate bytes in, signature algorithm name out.
export function signatureAlgorithm(der: Buffer): string {
  const certificate = readTlv(der, 0);
  if (certificate.tag !== SEQUENCE) throw new Error("Not a DER certificate");
  const toBeSigned = readTlv(der, certificate.start); // skip over the first inner block
  const algorithm = readTlv(der, toBeSigned.end); // the block right after it is the signature algorithm
  if (algorithm.tag !== SEQUENCE) throw new Error("Unexpected certificate layout");
  const oid = readTlv(der, algorithm.start); // its first item is the OID
  if (oid.tag !== OBJECT_IDENTIFIER) throw new Error("Unexpected certificate layout");
  const dotted = decodeOid(der.subarray(oid.start, oid.end));
  return NAMES[dotted] ?? `oid:${dotted}`; // unknown algorithms are kept as their OID, never dropped
}
