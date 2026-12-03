// pnpm seed: loads the real scans in runs/ into the local database, through the API itself, so every
// upload goes through the same checks and the same audit log as any other. Safe to run again: each file
// keeps the same serial number, and a CBOM already imported is recognised and skipped.
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { CbomSchema } from "@crypto-atlas/cbom";
import { parseNmapXml, toCbom } from "@crypto-atlas/sensors";
import { createApp } from "../app.js";
import { openDatabase } from "../db/client.js";
import { upgradeLegacyProbeCbom } from "../legacy.js";

const ROOT = new URL("../../../../", import.meta.url); // the repository root
const RUNS = new URL("runs/", ROOT);

// The same file always gets the same serial number, so seeding twice imports nothing twice
function serialFor(name: string): string {
  const h = createHash("sha256").update(`crypto-atlas-seed:${name}`).digest("hex");
  return `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

const { db, client } = await openDatabase(fileURLToPath(new URL("data/pglite", ROOT)));
const app = createApp(db);
const post = (path: string, body: unknown) =>
  app.request(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const say = (line: string) => process.stdout.write(`${line}\n`);

for (const entry of readdirSync(RUNS, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
  // A probe run: one CBOM file
  if (entry.isFile() && entry.name.endsWith(".cbom.json")) {
    const cbom = upgradeLegacyProbeCbom(CbomSchema.parse(JSON.parse(readFileSync(new URL(entry.name, RUNS), "utf8"))));
    const res = await post("/api/cboms", cbom);
    say(`${entry.name}: ${res.status} ${((await res.json()) as { status?: string; error?: string }).status ?? "refused"}`);
  }
  // An Nmap run: one XML file per server, made into one CBOM per folder
  if (entry.isDirectory() && entry.name.endsWith("-nmap")) {
    const folder = new URL(`${entry.name}/`, RUNS);
    const results = [];
    let started = 0;
    for (const file of readdirSync(folder).filter((f) => f.endsWith(".xml")).sort()) {
      const xml = readFileSync(new URL(file, folder), "utf8");
      started = Math.max(started, Number(/<nmaprun[^>]*\sstart="(\d+)"/.exec(xml)?.[1] ?? 0)); // when Nmap ran
      for (const target of parseNmapXml(xml)) if (target.status === "ok") results.push(target.result);
    }
    const timestamp = new Date(started * 1000 || Date.now()).toISOString();
    const res = await post("/api/cboms", toCbom(results, { serialNumber: serialFor(entry.name), timestamp }));
    say(`${entry.name}: ${res.status} ${((await res.json()) as { status?: string }).status ?? "refused"}`);
  }
}

// Example applications over the scanned servers. A 409 means it already exists from an earlier seed.
const applications = [
  { name: "Legacy TLS lab", description: "Servers kept on old TLS versions on purpose", endpoints: ["tls-v1-0.badssl.com:1010", "tls-v1-1.badssl.com:1011", "tls-v1-2.badssl.com:1012"] },
  { name: "Certificate lab", description: "Expired, self-signed and different key types", endpoints: ["expired.badssl.com:443", "self-signed.badssl.com:443", "rsa2048.badssl.com:443", "ecc256.badssl.com:443"] },
  { name: "Post-quantum pilot", description: "Hybrid ML-KEM key exchange", endpoints: ["pq.cloudflareresearch.com:443"] },
];
for (const a of applications) say(`application "${a.name}": ${(await post("/api/applications", a)).status}`);

await client.close();
