// The real run: `pnpm scan` probes every target in scope.json and writes one CBOM to runs/.
// `pnpm scan host:port` probes just that server, and only if it is in scope.json: anything else is refused before
// a connection is opened.
// It only runs when someone types the command; CI never touches the internet.
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { pickTargets } from "../pick-targets.js";
import { loadScope } from "../scope-check.js";
import { RateLimiter } from "../rate-limiter.js";
import { fromProbe, probeEndpoint, type ProbeResult } from "../tls-probe.js";
import { toCbom } from "../to-cbom.js";

// Output goes through process.stdout, not console.log (our lint rule): this is the command's real output
const say = (line: string): void => {
  process.stdout.write(`${line}\n`);
};

async function main(): Promise<void> {
  const scope = loadScope(JSON.parse(readFileSync("scope.json", "utf8"))); // checked by zod: a broken file stops here
  const named = process.argv.slice(2); // pnpm scan [host:port ...]
  const targets = pickTargets(scope, named); // refuses anything not in scope.json, before any connection
  const limiter = new RateLimiter(250); // ONE limiter shared by every target, so the gap holds across the whole scan

  say(`Scanning ${targets.length} ${targets.length === 1 ? "target" : "targets"} from scope.json\n`);
  const results: ProbeResult[] = [];

  // One target after another, never in parallel
  for (const target of targets) {
    const id = `${target.host}:${target.port}`;
    try {
      const result = await probeEndpoint(target.host, target.port, { scope, rateLimiter: limiter });
      results.push(result);
      const certificate = result.certificates[0];
      const groups = result.endpoint.keyExchangeGroups.join(", ") || "none";
      say(`${id}`);
      say(`  TLS:          ${result.endpoint.tlsVersions.join(", ")}`);
      say(`  Ciphers:      ${result.endpoint.cipherSuites.join(", ")}`);
      say(`  Key exchange: ${groups}`);
      say(`  Certificate:  ${certificate ? `${certificate.keyType}-${certificate.keySize}, ${certificate.signatureAlgorithm}, expires ${certificate.notAfter.slice(0, 10)}` : "none"}`);
      say(`  Trusted:      ${result.chainTrusted ? "yes" : `no (${result.trustError ?? "unknown reason"})`}\n`);
    } catch (error) {
      // One unreachable target must not stop the whole scan: report it and carry on
      say(`${id}\n  FAILED: ${error instanceof Error ? error.message : String(error)}\n`);
    }
  }

  const timestamp = new Date().toISOString();
  const cbom = toCbom(results.map(fromProbe), { serialNumber: `urn:uuid:${randomUUID()}`, timestamp });
  mkdirSync("runs", { recursive: true });
  // A scan of chosen servers gets its own file name, so it never overwrites the day's full scan
  const only = named.length ? `-${targets.map((t) => `${t.host}_${t.port}`).join("+")}` : "";
  const file = `runs/${timestamp.slice(0, 10)}-probe${only}.cbom.json`;
  writeFileSync(file, `${JSON.stringify(cbom, null, 2)}\n`);
  say(`${results.length} of ${targets.length} targets probed. CBOM written to ${file}`);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1; // a failed scan is a failed command, so scripts and CI can tell
});
