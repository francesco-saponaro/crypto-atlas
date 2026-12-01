import { isIP } from "node:net"; // tells us whether a host is an IP address or a name
import tls from "node:tls"; // Node's built-in TLS client: no extra dependency
import {
  EndpointSchema,
  endpointId,
  normalizeGroup,
  type Certificate,
  type Endpoint,
  type Scope,
  type TlsVersion,
} from "@crypto-atlas/cbom";
import { certificateFromDer } from "./certificate-details.js";
import { RateLimiter } from "./rate-limiter.js";
import { assertInScope } from "./scope-check.js";
import type { SensorResult } from "./sensor-result.js";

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
  scope: Scope; // REQUIRED: the list of what may be scanned. There is no way to call the probe without one
  rateLimiter?: RateLimiter; // shared between probes in a scan, so the gap holds across all of them
  timeoutMs?: number; // how long to wait for each handshake before giving up (100 ms to 30 s)
  totalTimeoutMs?: number; // how long the whole probe may take, all handshakes together (100 ms to 2 min)
}

const DEFAULT_GAP_MS = 250; // the rate limit when no limiter is passed in: at most 4 connections a second

// Refuse timeouts that are mistakes: zero, negative, not a whole number, or long enough to hang a scan
function checkTimeout(name: string, value: number, max: number): void {
  if (!Number.isInteger(value) || value < 100 || value > max) {
    throw new Error(`${name} must be a whole number of milliseconds between 100 and ${max}`);
  }
}

// What was agreed at one TLS version: kept per version, because a CBOM describes each version separately
export interface AcceptedVersion {
  version: TlsVersion;
  cipherSuite: string;
  keyExchangeGroup?: string;
}

export interface ProbeResult {
  endpoint: Endpoint; // what the server accepts, checked by EndpointSchema
  accepted: AcceptedVersion[]; // the same information, version by version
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
      const rawGroup =
        keyInfo && "name" in keyInfo && typeof keyInfo.name === "string" ? keyInfo.name : undefined;
      // One spelling per group, shared with Nmap ("prime256v1" and "secp256r1" are the same curve)
      const group = rawGroup ? (normalizeGroup(rawGroup) ?? undefined) : undefined;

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
  {
    scope,
    rateLimiter = new RateLimiter(DEFAULT_GAP_MS),
    timeoutMs = 5_000,
    totalTimeoutMs = 30_000,
  }: ProbeOptions,
): Promise<ProbeResult> {
  // Every check happens BEFORE any network traffic:
  const id = endpointId(host, port); // 1. host and port are valid
  assertInScope(scope, host, port); // 2. we are allowed to scan this target; throws OutOfScopeError if not
  checkTimeout("timeoutMs", timeoutMs, 30_000); // 3. the timeouts are sensible
  checkTimeout("totalTimeoutMs", totalTimeoutMs, 120_000);

  const cleanHost = id.slice(0, id.lastIndexOf(":")); // the cleaned host from the id
  const deadline = Date.now() + totalTimeoutMs; // the whole probe must finish by this time

  // One handshake per version, one after another (not in parallel), so we're gentle with the server
  const handshakes: Handshake[] = [];
  for (const [nodeVersion, ourVersion] of VERSIONS) {
    await rateLimiter.wait(); // the rate limit: wait for our turn before every connection
    const remaining = deadline - Date.now();
    if (remaining <= 0) break; // out of time: stop trying more versions, keep what we already found
    const result = await handshake(cleanHost, port, nodeVersion, ourVersion, Math.min(timeoutMs, remaining));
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

  // Version by version: which cipher and key-exchange group the server picked at each one
  const accepted = handshakes.map((h) => {
    const entry: AcceptedVersion = { version: h.version, cipherSuite: h.cipherSuite };
    if (h.keyExchangeGroup) entry.keyExchangeGroup = h.keyExchangeGroup;
    return entry;
  });

  const result: ProbeResult = { endpoint, accepted, certificates, chainTrusted: newest.trusted };
  if (newest.trustError) result.trustError = newest.trustError;
  return result;
}

// The probe's result in the shape every sensor shares, ready for toCbom and correlation.
export function fromProbe(result: ProbeResult): SensorResult {
  return {
    sensor: "tls-probe",
    endpoint: result.endpoint,
    versions: result.accepted.map((a) => ({
      version: a.version,
      cipherSuites: [a.cipherSuite], // the probe sees only the one cipher the server picked
      keyExchangeGroups: a.keyExchangeGroup ? [a.keyExchangeGroup] : [],
    })),
    certificates: result.certificates,
    chainTrusted: result.chainTrusted,
  };
}
