import { isIP } from "node:net"; // tells us whether a host is an IP address or a name
import tls from "node:tls"; // Node's built-in TLS client: no extra dependency
import {
  EndpointSchema,
  endpointId,
  type Certificate,
  type Endpoint,
  type TlsVersion,
} from "@crypto-atlas/cbom";
import { certificateFromDer } from "./certificate-details.js";

// The four TLS versions the probe tests, one handshake each.
// Left: Node's name for the version. Right: our name for it (from TlsVersionSchema).
// SSLv3 isn't here because modern Node can't speak it at all; Nmap reports it if a server still does.
const VERSIONS = [
  ["TLSv1", "TLSv1.0"],
  ["TLSv1.1", "TLSv1.1"],
  ["TLSv1.2", "TLSv1.2"],
  ["TLSv1.3", "TLSv1.3"],
] as const;

export interface ProbeOptions {
  timeoutMs?: number; // how long to wait for each handshake before giving up
}

export interface ProbeResult {
  endpoint: Endpoint; // what the server accepts, checked by EndpointSchema
  certificates: Certificate[]; // the chain it presented, each checked by CertificateSchema
  chainTrusted: boolean; // false if a browser would have refused this certificate chain
  trustError?: string; // why it isn't trusted, e.g. "self-signed certificate"
}

// What one handshake at one forced version tells us.
interface Handshake {
  version: TlsVersion;
  cipherSuite: string;
  keyExchangeGroup?: string; // missing when the server uses no separate key exchange (old RSA key transport)
  chain: Buffer[]; // the raw bytes of each certificate the server sent
  trusted: boolean;
  trustError?: string;
}

// Try ONE handshake, forced to exactly one TLS version.
// Resolves with what was agreed, or null if the server refused that version (or didn't answer in time).
function handshake(
  host: string,
  port: number,
  nodeVersion: tls.SecureVersion,
  ourVersion: TlsVersion,
  timeoutMs: number,
): Promise<Handshake | null> {
  return new Promise((resolve) => {
    const options: tls.ConnectionOptions = {
      host,
      port,
      minVersion: nodeVersion, // min and max set to the same version: only this version may be agreed
      maxVersion: nodeVersion,
      // Inspect, don't trust: a browser would hang up on a bad certificate, but then we could never report it.
      // We still record whether the chain is trusted (see `trusted` below).
      rejectUnauthorized: false,
      // Modern OpenSSL refuses old versions and weak ciphers by default. SECLEVEL=0 lowers that bar ONLY for these
      // test handshakes, so we can detect servers that still accept them. No real data is ever sent over them.
      ciphers: "DEFAULT:@SECLEVEL=0",
    };
    if (!isIP(host)) options.servername = host; // SNI: tell the server which site we want; not allowed for raw IPs

    const socket = tls.connect(options);

    // Guardrail: never wait forever on a server that doesn't answer
    const timer = setTimeout(() => {
      socket.destroy();
      resolve(null);
    }, timeoutMs);

    socket.once("secureConnect", () => {
      clearTimeout(timer);

      const cipher = socket.getCipher(); // the cipher suite the server picked
      const keyInfo = socket.getEphemeralKeyInfo(); // the key-exchange group, e.g. X25519 or X25519MLKEM768
      const group =
        keyInfo && "name" in keyInfo && typeof keyInfo.name === "string" ? keyInfo.name : undefined;

      // Walk the chain: the server's certificate, then the one that signed it, and so on.
      // `seen` stops the walk at the root, which points to itself, so we never loop forever.
      const chain: Buffer[] = [];
      const seen = new Set<string>();
      let current: tls.DetailedPeerCertificate | undefined = socket.getPeerCertificate(true);
      while (current?.raw && !seen.has(current.fingerprint256)) {
        seen.add(current.fingerprint256);
        chain.push(current.raw);
        current = current.issuerCertificate;
      }

      const result: Handshake = {
        version: ourVersion,
        cipherSuite: cipher.standardName || cipher.name, // the standard (IANA) name when Node knows it
        chain,
        trusted: socket.authorized, // would a browser have trusted this chain?
      };
      if (group) result.keyExchangeGroup = group;
      if (socket.authorizationError) result.trustError = String(socket.authorizationError);

      socket.end(); // close politely: we only wanted the handshake
      resolve(result);
    });

    // Refused version, closed port, reset connection: all mean "not accepted", not a crash
    socket.once("error", () => {
      clearTimeout(timer);
      socket.destroy();
      resolve(null);
    });
  });
}

// The public function: probe one server and report everything its TLS setup accepts.
export async function probeEndpoint(
  host: string,
  port: number,
  { timeoutMs = 5000 }: ProbeOptions = {},
): Promise<ProbeResult> {
  const id = endpointId(host, port); // also validates host and port: throws on bad input before any network traffic
  const cleanHost = id.slice(0, id.lastIndexOf(":")); // the cleaned host from the id

  // One handshake per version, one after another (not in parallel), so we're gentle with the server
  const handshakes: Handshake[] = [];
  for (const [nodeVersion, ourVersion] of VERSIONS) {
    const result = await handshake(cleanHost, port, nodeVersion, ourVersion, timeoutMs);
    if (result) handshakes.push(result);
  }

  if (handshakes.length === 0) {
    throw new Error(`No TLS handshake succeeded with ${id}`); // nothing answered: say so plainly
  }

  // The certificates come from the newest version accepted: that's what a normal visitor would see
  const newest = handshakes[handshakes.length - 1];
  if (!newest) throw new Error("unreachable"); // satisfies strict TypeScript: the list isn't empty here
  const certificates = newest.chain.map(certificateFromDer);

  // Gather every distinct cipher and group seen across all the handshakes
  const unique = (values: (string | undefined)[]): string[] =>
    [...new Set(values.filter((v): v is string => v !== undefined))];

  // Check our own output against the shared schema before returning it
  const endpoint = EndpointSchema.parse({
    host: cleanHost,
    port,
    tlsVersions: handshakes.map((h) => h.version),
    cipherSuites: unique(handshakes.map((h) => h.cipherSuite)),
    keyExchangeGroups: unique(handshakes.map((h) => h.keyExchangeGroup)),
    certificateFingerprints: certificates.map((c) => c.fingerprint),
  });

  const result: ProbeResult = { endpoint, certificates, chainTrusted: newest.trusted };
  if (newest.trustError) result.trustError = newest.trustError;
  return result;
}
