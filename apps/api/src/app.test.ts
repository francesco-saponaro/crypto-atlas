import { readFileSync } from "node:fs";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import type { Certificate } from "@crypto-atlas/cbom";
import { parseNmapXml, toCbom, type SensorResult } from "@crypto-atlas/sensors";
import { createApp, MAX_UPLOAD_BYTES } from "./app.js";
import { openDatabase } from "./db/client.js";

let client: PGlite;
let app: ReturnType<typeof createApp>;
beforeAll(async () => {
  const opened = await openDatabase(); // real PostgreSQL in memory, all migrations applied
  client = opened.client;
  app = createApp(opened.db, { now: () => new Date("2026-12-03T00:00:00Z") }); // a fixed "today"
});
afterAll(async () => {
  await client.close();
});
beforeEach(async () => {
  await client.exec("truncate sources, endpoints, certificates, applications, audit_log cascade");
});

// ── test data, made by the real sensors' code, so the API reads exactly what they write ──
const certificate: Certificate = {
  fingerprint: "a".repeat(64),
  subject: "CN=shop.example.com",
  keyType: "RSA",
  keySize: 2048,
  signatureAlgorithm: "sha256WithRSAEncryption",
  notAfter: "2027-06-01T00:00:00.000Z",
};
function probeResult(host = "shop.example.com"): SensorResult {
  return {
    sensor: "tls-probe",
    endpoint: {
      host,
      port: 443,
      tlsVersions: ["TLSv1.3"],
      cipherSuites: ["TLS_AES_128_GCM_SHA256"],
      keyExchangeGroups: ["X25519MLKEM768"],
      certificateFingerprints: [certificate.fingerprint],
    },
    versions: [{ version: "TLSv1.3", cipherSuites: ["TLS_AES_128_GCM_SHA256"], keyExchangeGroups: ["X25519MLKEM768"] }],
    certificates: [certificate],
    chainTrusted: true,
  };
}
const serial = (n: number) => `urn:uuid:00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const cbom = (results: SensorResult[], n = 1) => toCbom(results, { serialNumber: serial(n), timestamp: "2026-12-01T10:00:00.000Z" });

// Sends an upload the way any HTTP client would
const upload = (body: unknown, contentType = "application/json") =>
  app.request("/api/cboms", {
    method: "POST",
    headers: { "content-type": contentType },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });

const count = async (table: string) => Number((await client.query<{ n: number }>(`select count(*)::int as n from ${table}`)).rows[0]?.n);
const auditRows = async () =>
  (await client.query<{ outcome: string; details: Record<string, unknown> }>("select outcome, details from audit_log order by id")).rows;

describe("POST /api/cboms", () => {
  it("imports a CBOM: the endpoint, its certificate, what the sensor saw, and the link between them", async () => {
    const res = await upload(cbom([probeResult()]));
    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({
      status: "imported",
      counts: { endpoints: 1, certificates: 1, observations: 1, links: 1 },
    });
    const { rows } = await client.query("select endpoint_id, sensor, tls_versions, key_exchange_groups, chain_trusted from endpoint_observations");
    expect(rows).toEqual([
      {
        endpoint_id: "shop.example.com:443",
        sensor: "tls-probe",
        tls_versions: ["TLSv1.3"],
        key_exchange_groups: ["X25519MLKEM768"],
        chain_trusted: true,
      },
    ]);
    expect(await auditRows()).toEqual([{ outcome: "imported", details: { endpoints: 1, certificates: 1, observations: 1, links: 1 } }]);
  });

  it("makes re-imports safe: the same CBOM twice is stored once, and the second answer says so", async () => {
    const first = await (await upload(cbom([probeResult()]))).json();
    const again = await upload(cbom([probeResult()]));
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({ status: "already-imported", sourceId: first.sourceId });
    expect(await count("sources")).toBe(1);
    expect(await count("endpoint_observations")).toBe(1);
    expect((await auditRows()).map((r) => r.outcome)).toEqual(["imported", "already-imported"]);
  });

  it("keeps one certificate when two scans see it, with a link from each scan", async () => {
    await upload(cbom([probeResult()], 1));
    await upload(cbom([probeResult()], 2));
    expect(await count("certificates")).toBe(1);
    expect(await count("endpoint_certificates")).toBe(2);
  });

  it("keeps the probe's and Nmap's reports on the same endpoint side by side", async () => {
    const probe = probeResult();
    // Nmap's report: same server and versions, but no certificates and no chain check
    const nmap: SensorResult = {
      sensor: "nmap",
      endpoint: { ...probe.endpoint, certificateFingerprints: [] },
      versions: probe.versions,
      certificates: [],
    };
    await upload(cbom([probeResult(), nmap]));
    const { rows } = await client.query("select sensor, chain_trusted from endpoint_observations order by sensor");
    expect(rows).toEqual([
      { sensor: "nmap", chain_trusted: null }, // Nmap can't tell
      { sensor: "tls-probe", chain_trusted: true },
    ]);
  });

  it("imports a real Nmap report end to end (Cloudflare, 1 Dec 2026)", async () => {
    const xml = readFileSync(new URL("../../../packages/sensors/test-fixtures/nmap/pq.cloudflareresearch.com_443.xml", import.meta.url), "utf8");
    const results = parseNmapXml(xml).flatMap((r) => (r.status === "ok" ? [r.result] : []));
    const res = await upload(cbom(results));
    expect(res.status).toBe(201);
    const { rows } = await client.query<{ tls_versions: string[]; key_exchange_groups: string[] }>(
      "select tls_versions, key_exchange_groups from endpoint_observations",
    );
    expect(rows[0]?.tls_versions).toHaveLength(4);
    expect(rows[0]?.key_exchange_groups).toContain("X25519MLKEM768");
  });
});

describe("what the route refuses", () => {
  it("refuses an upload over 5 MB, and stores nothing", async () => {
    const res = await upload("x".repeat(MAX_UPLOAD_BYTES + 1));
    expect(res.status).toBe(413);
    expect(await count("sources")).toBe(0);
    expect(await auditRows()).toEqual([{ outcome: "rejected", details: { reason: "too-large" } }]);
  });

  it("refuses anything that isn't JSON", async () => {
    expect((await upload("<cbom/>", "application/xml")).status).toBe(415);
  });

  it("refuses broken JSON", async () => {
    const res = await upload("{ not json");
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid-json" });
  });

  it("refuses a CBOM that breaks the schema, says where, and never echoes the value back", async () => {
    const bad = { ...cbom([probeResult()]), specVersion: "9.9", sneaky: "<script>alert(1)</script>" };
    const res = await upload(bad);
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe("invalid-cbom");
    expect(body.issues.map((i: { path: string }) => i.path)).toContain("specVersion");
    expect(JSON.stringify(body)).not.toContain("<script>");
  });

  it("refuses a CBOM whose parts don't fit together (a protocol with no endpoint)", async () => {
    const bad = cbom([probeResult()]);
    const protocol = bad.components.find((c) => c.cryptoProperties.assetType === "protocol");
    if (protocol) protocol.properties = protocol.properties?.filter((p) => p.name !== "crypto-atlas:endpoint");
    const res = await upload(bad);
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("unreadable-cbom");
  });

  it("is all or nothing: when the database refuses one row, NOTHING from that upload is stored", async () => {
    // A link to a certificate that isn't in the CBOM: everything else is fine
    const bad = cbom([probeResult()]);
    bad.dependencies.push({ ref: bad.components.find((c) => c.cryptoProperties.assetType === "protocol")?.["bom-ref"] ?? "", dependsOn: [`certificate:${"b".repeat(64)}`] });
    const res = await upload(bad);
    expect(res.status).toBe(422);
    expect(await res.json()).toEqual({ error: "rejected-by-database", rule: "endpoint_certificates_certificate_fk" });
    // The source, endpoint, certificate and observation that came before the bad link were rolled back too
    for (const table of ["sources", "endpoints", "certificates", "endpoint_observations", "endpoint_certificates"]) {
      expect(await count(table)).toBe(0);
    }
    // ...but the refusal itself is on record
    expect(await auditRows()).toEqual([{ outcome: "rejected", details: { reason: "rejected-by-database" } }]);
  });
});

describe("the audit log", () => {
  it("can't be rewritten or deleted, even with raw SQL", async () => {
    await upload(cbom([probeResult()]));
    await expect(client.query("update audit_log set outcome = 'rejected'")).rejects.toThrow("audit_log is append-only");
    await expect(client.query("delete from audit_log")).rejects.toThrow("audit_log is append-only");
  });
});

describe("GET /api/endpoints (correlation through the API)", () => {
  it("shows the real ecc256 disagreement: the probe's report plus Nmap's real 1 Dec scan", async () => {
    // The probe's 30 Nov result for ecc256: TLS 1.0, 1.1 and 1.2
    const probe: SensorResult = {
      sensor: "tls-probe",
      endpoint: {
        host: "ecc256.badssl.com",
        port: 443,
        tlsVersions: ["TLSv1.0", "TLSv1.1", "TLSv1.2"],
        cipherSuites: ["ECDHE-ECDSA-AES128-GCM-SHA256"],
        keyExchangeGroups: ["X25519"],
        certificateFingerprints: [],
      },
      versions: (["TLSv1.0", "TLSv1.1", "TLSv1.2"] as const).map((version) => ({
        version,
        cipherSuites: ["ECDHE-ECDSA-AES128-GCM-SHA256"],
        keyExchangeGroups: ["X25519"],
      })),
      certificates: [],
      chainTrusted: true,
    };
    await upload(toCbom([probe], { serialNumber: serial(30), timestamp: "2026-11-30T10:00:00.000Z" }));
    // Nmap's real report, which only saw TLS 1.1
    const xml = readFileSync(new URL("../../../packages/sensors/test-fixtures/nmap/ecc256.badssl.com_443.xml", import.meta.url), "utf8");
    const nmap = parseNmapXml(xml).flatMap((r) => (r.status === "ok" ? [r.result] : []));
    await upload(toCbom(nmap, { serialNumber: serial(31), timestamp: "2026-12-01T10:00:00.000Z" }));

    const res = await app.request("/api/endpoints/ecc256.badssl.com:443");
    expect(res.status).toBe(200);
    const server = await res.json();
    expect(server.tlsVersions.map((f: { value: string }) => f.value)).toEqual(["TLSv1.0", "TLSv1.1", "TLSv1.2"]);
    expect(server.reports.map((r: { sensor: string }) => r.sensor)).toEqual(["nmap", "tls-probe"]);
    expect(server.disagreements[0].bySensor.nmap).toEqual(["TLSv1.1"]);

    const all = await (await app.request("/api/endpoints")).json();
    expect(all.endpoints).toHaveLength(1);
  });

  it("answers 404 for a server it has never seen", async () => {
    expect((await app.request("/api/endpoints/nowhere.example.com:443")).status).toBe(404);
  });
});

describe("findings through the API", () => {
  it("attaches the policy engine's findings to each server", async () => {
    // TLS 1.0 accepted, classical key exchange only, an RSA-2048 certificate
    const weak: SensorResult = {
      ...probeResult("old.example.com"),
      versions: [{ version: "TLSv1.0", cipherSuites: ["ECDHE-RSA-AES128-SHA"], keyExchangeGroups: ["X25519"] }],
    };
    weak.endpoint = { ...weak.endpoint, tlsVersions: ["TLSv1.0"] };
    await upload(cbom([weak], 40));
    const server = await (await app.request("/api/endpoints/old.example.com:443")).json();
    expect(server.findings.map((f: { rule: string }) => f.rule)).toEqual([
      "weak-tls-version",
      "short-rsa-key",
      "no-post-quantum-key-exchange",
    ]);
  });
});

describe("applications and their readiness", () => {
  const post = (body: unknown) =>
    app.request("/api/applications", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  it("creates an application, scores it by its weakest server, and audits the creation", async () => {
    await upload(cbom([probeResult("shop.example.com")], 50)); // TLS 1.3 + post-quantum, but an RSA-2048 key
    const res = await post({ name: "Shop", endpoints: ["Shop.Example.com:443"] });
    expect(res.status).toBe(201);

    const { applications } = await (await app.request("/api/applications")).json();
    expect(applications).toHaveLength(1);
    expect(applications[0].name).toBe("Shop");
    expect(applications[0].readiness).toMatchObject({ score: 90, grade: "ready", weakestEndpoint: "shop.example.com:443" });
    expect(applications[0].readiness.findings.map((f: { rule: string }) => f.rule)).toEqual(["short-rsa-key"]);

    const { rows } = await client.query("select action, outcome from audit_log where action = 'application.create'");
    expect(rows).toEqual([{ action: "application.create", outcome: "created" }]);
  });

  it("refuses a second application whose name differs only in case (409)", async () => {
    await upload(cbom([probeResult("shop.example.com")], 51));
    await post({ name: "Shop", endpoints: ["shop.example.com:443"] });
    const again = await post({ name: "shop", endpoints: ["shop.example.com:443"] });
    expect(again.status).toBe(409);
    expect(await again.json()).toEqual({ error: "name-taken" });
  });

  it("refuses a server that was never scanned, and stores nothing (one transaction)", async () => {
    const res = await post({ name: "Ghost", endpoints: ["ghost.example.com:443"] });
    expect(res.status).toBe(422);
    expect(await res.json()).toEqual({ error: "rejected-by-database", rule: "application_endpoints_endpoint_fk" });
    expect(await count("applications")).toBe(0); // the application row was rolled back with the membership
  });

  it("refuses a bad request before touching the database", async () => {
    const res = await post({ name: "", endpoints: [] });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid-application");
  });

  it("lists every finding across all servers, worst first", async () => {
    const weak: SensorResult = {
      ...probeResult("old.example.com"),
      versions: [{ version: "TLSv1.0", cipherSuites: ["ECDHE-RSA-AES128-SHA"], keyExchangeGroups: ["X25519"] }],
    };
    weak.endpoint = { ...weak.endpoint, tlsVersions: ["TLSv1.0"] };
    await upload(cbom([probeResult("shop.example.com"), weak], 52));
    const { findings } = await (await app.request("/api/findings")).json();
    expect(findings[0]).toMatchObject({ endpointId: "old.example.com:443", rule: "weak-tls-version", severity: "high" });
    expect(findings.map((f: { severity: string }) => f.severity)).toEqual(["high", "medium", "medium", "medium"]);
  });
});

