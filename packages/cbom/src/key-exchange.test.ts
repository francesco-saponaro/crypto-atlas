import { describe, expect, it } from "vitest";
import { isPostQuantumGroup, normalizeGroup } from "./key-exchange.js";

describe("normalizeGroup", () => {
  it("gives the probe's and Nmap's names for P-256 the same spelling", () => {
    expect(normalizeGroup("prime256v1")).toBe("secp256r1"); // the probe (OpenSSL)
    expect(normalizeGroup("secp256r1")).toBe("secp256r1"); // Nmap
  });

  it("gives the probe's and Nmap's names for X25519 the same spelling", () => {
    expect(normalizeGroup("X25519")).toBe("X25519");
    expect(normalizeGroup("ecdh_x25519")).toBe("X25519");
  });

  it("keeps the post-quantum hybrid group", () => {
    expect(normalizeGroup("X25519MLKEM768")).toBe("X25519MLKEM768");
  });

  it("names classic Diffie-Hellman with its size", () => {
    expect(normalizeGroup("dh 1024")).toBe("DH-1024");
  });

  it("returns null for RSA key transport, which has no separate key exchange", () => {
    expect(normalizeGroup("rsa 2048")).toBeNull();
  });

  it("keeps an unknown name as written instead of dropping it", () => {
    expect(normalizeGroup("brainpoolP256r1")).toBe("brainpoolP256r1");
  });
});

describe("isPostQuantumGroup", () => {
  it("knows the hybrid ML-KEM group is post-quantum and X25519 alone is not", () => {
    expect(isPostQuantumGroup("X25519MLKEM768")).toBe(true);
    expect(isPostQuantumGroup("X25519")).toBe(false);
  });
});
