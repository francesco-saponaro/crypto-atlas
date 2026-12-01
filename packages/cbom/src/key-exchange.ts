// The two sensors name the same key-exchange group differently: the probe (OpenSSL) says "prime256v1" and
// "X25519", Nmap says "secp256r1" and "ecdh_x25519". If we stored both spellings, correlation would see a
// disagreement that isn't real. Every sensor passes its names through here, so one group has ONE name.

const ALIASES: Record<string, string> = {
  x25519: "X25519",
  ecdh_x25519: "X25519",
  x448: "X448",
  ecdh_x448: "X448",
  prime256v1: "secp256r1", // the same curve, also called P-256
  secp256r1: "secp256r1",
  "p-256": "secp256r1",
  secp384r1: "secp384r1",
  "p-384": "secp384r1",
  secp521r1: "secp521r1",
  "p-521": "secp521r1",
  x25519mlkem768: "X25519MLKEM768", // hybrid post-quantum: ML-KEM plus X25519
  secp256r1mlkem768: "SecP256r1MLKEM768",
  mlkem768: "MLKEM768",
  mlkem1024: "MLKEM1024",
};

// Returns the one name for a group, or null when the text isn't a key-exchange group at all.
export function normalizeGroup(raw: string): string | null {
  const name = raw.trim().toLowerCase();
  if (!name) return null;
  const known = ALIASES[name];
  if (known) return known;
  const dh = /^(?:dh|ffdhe)\s*(\d+)$/.exec(name); // classic Diffie-Hellman, e.g. Nmap's "dh 1024"
  if (dh) return `DH-${dh[1]}`;
  if (/^rsa\s*\d+$/.test(name)) return null; // "rsa 2048" = RSA key transport: no separate key exchange
  return raw.trim(); // unknown: keep it as written, never drop it
}

// The groups a quantum computer can't break. Anything else is quantum-vulnerable.
const POST_QUANTUM = new Set(["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768", "MLKEM1024"]);

export function isPostQuantumGroup(group: string): boolean {
  return POST_QUANTUM.has(group);
}
