// The HTTP API:
//   POST /api/cboms          a CBOM upload
//   GET  /api/endpoints      the correlated inventory, each server with its findings
//   GET  /api/findings       every finding, worst first
//   GET  /api/applications   each application with its readiness score; POST creates one
// Every step that can refuse an upload, in order, cheapest first:
//   1. too big?            -> 413, before reading it
//   2. not JSON?           -> 415 (wrong type) or 400 (broken JSON)
//   3. not a valid CBOM?   -> 400, with what's wrong (zod)
//   4. doesn't fit together? -> 400 (a missing hash, a bad endpoint...)
//   5. database refuses?   -> 422, naming the rule; nothing is stored (one transaction)
// Every attempt, accepted or refused, gets one line in the audit log.
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { CbomSchema, NewApplicationSchema } from "@crypto-atlas/cbom";
import type { Database } from "./db/client.js";
import { audit } from "./audit.js";
import { UnreadableCbomError, cbomToRows } from "./cbom-to-rows.js";
import { databaseRule } from "./db-errors.js";
import { importRows } from "./import-cbom.js";
import { loadInventory } from "./inventory.js";
import { evaluate, type Finding } from "./policy.js";
import { applicationReadiness, worstFirst } from "./readiness.js";
import { createApplication, listApplications } from "./applications.js";

export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB: a 5,000-component CBOM is well under this

export interface AppOptions {
  now?: () => Date; // the clock, injectable so tests can fix "today" (certificate expiry depends on it)
}

export function createApp(db: Database, { now = () => new Date() }: AppOptions = {}) {
  const app = new Hono();

  app.post(
    "/api/cboms",
    // 1. Size limit. Checked while the body streams in, so a 2 GB upload is cut off at 5 MB, not read whole.
    bodyLimit({
      maxSize: MAX_UPLOAD_BYTES,
      onError: async (c) => {
        await audit(db, { outcome: "rejected", details: { reason: "too-large" } });
        return c.json({ error: "too-large", maxBytes: MAX_UPLOAD_BYTES }, 413);
      },
    }),
    async (c) => {
      const reject = async (status: 400 | 415 | 422, body: Record<string, unknown>, serialNumber?: string) => {
        await audit(db, { outcome: "rejected", serialNumber, details: { reason: String(body["error"]) } });
        return c.json(body, status);
      };

      // 2. JSON only
      if (!(c.req.header("content-type") ?? "").startsWith("application/json")) {
        return reject(415, { error: "unsupported-media-type", expected: "application/json" });
      }
      let body: unknown;
      try {
        body = await c.req.json();
      } catch {
        return reject(400, { error: "invalid-json" });
      }

      // 3. The CBOM's shape and every field's limits (CbomSchema, shared with the sensors)
      const parsed = CbomSchema.safeParse(body);
      if (!parsed.success) {
        // Say WHERE and WHAT is wrong, never echo the values back; at most 20 issues
        const issues = parsed.error.issues.slice(0, 20).map((i) => ({ path: i.path.join("."), message: i.message }));
        return reject(400, { error: "invalid-cbom", issues });
      }
      const cbom = parsed.data;

      try {
        // 4. Turn it into rows. 5. Store it, all or nothing.
        const result = await importRows(db, cbomToRows(cbom));
        await audit(db, {
          outcome: result.status,
          serialNumber: cbom.serialNumber,
          details: result.status === "imported" ? result.counts : {},
        });
        return c.json(result, result.status === "imported" ? 201 : 200);
      } catch (error) {
        if (error instanceof UnreadableCbomError) {
          return reject(400, { error: "unreadable-cbom", message: error.message }, cbom.serialNumber);
        }
        const refused = databaseRule(error);
        if (refused) return reject(422, { error: "rejected-by-database", rule: refused.rule }, cbom.serialNumber);
        throw error; // anything else is a real bug: Hono answers 500 without leaking details
      }
    },
  );

  // The correlated inventory: one record per server, built from every sensor's latest report
  // Each server comes with its findings from the policy engine
  const withFindings = async () => {
    const today = now();
    return (await loadInventory(db)).map((server) => ({ ...server, findings: evaluate(server, today) }));
  };

  app.get("/api/endpoints", async (c) => c.json({ endpoints: await withFindings() }));

  // Every finding on every server, worst first: "start here"
  app.get("/api/findings", async (c) => {
    const servers = await withFindings();
    return c.json({ findings: worstFirst(servers.flatMap((s) => s.findings.map((f) => ({ ...f, endpointId: s.id })))) });
  });

  // Every application with its readiness score, least ready first
  const withReadiness = async () => {
    const findingsByServer = new Map<string, Finding[]>((await withFindings()).map((s) => [s.id, s.findings]));
    return (await listApplications(db))
      .map((a) => ({ ...a, readiness: applicationReadiness(a.endpointIds, findingsByServer) }))
      .sort((a, b) => a.readiness.score - b.readiness.score || a.name.localeCompare(b.name));
  };
  app.get("/api/applications", async (c) => c.json({ applications: await withReadiness() }));
  app.get("/api/applications/:id", async (c) => {
    const found = (await withReadiness()).find((a) => a.id === c.req.param("id"));
    return found ? c.json(found) : c.json({ error: "not-found" }, 404);
  });

  // Create an application: zod first, then the database's rules, in one transaction, audited either way
  app.post("/api/applications", bodyLimit({ maxSize: 64 * 1024, onError: (c) => c.json({ error: "too-large" }, 413) }), async (c) => {
    const rejected = async (status: 400 | 409 | 422, body: Record<string, unknown>) => {
      await audit(db, { action: "application.create", outcome: "rejected", details: { reason: String(body["error"]) } });
      return c.json(body, status);
    };
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return rejected(400, { error: "invalid-json" });
    }
    const parsed = NewApplicationSchema.safeParse(body);
    if (!parsed.success) {
      return rejected(400, { error: "invalid-application", issues: parsed.error.issues.slice(0, 20).map((i) => ({ path: i.path.join("."), message: i.message })) });
    }
    try {
      const id = await createApplication(db, parsed.data);
      await audit(db, { action: "application.create", outcome: "created", details: { name: parsed.data.name, endpoints: parsed.data.endpoints.length } });
      return c.json({ id }, 201);
    } catch (error) {
      const refused = databaseRule(error);
      if (refused?.rule === "applications_name_unique") return rejected(409, { error: "name-taken" });
      if (refused) return rejected(422, { error: "rejected-by-database", rule: refused.rule }); // e.g. a server never scanned
      throw error;
    }
  });

  // One server, by its id, e.g. /api/endpoints/shop.example.com:443
  app.get("/api/endpoints/:id", async (c) => {
    const id = c.req.param("id");
    if (id.length > 260) return c.json({ error: "not-found" }, 404); // longer than any host:port can be
    const found = (await withFindings()).find((e) => e.id === id);
    return found ? c.json(found) : c.json({ error: "not-found" }, 404);
  });

  // A crash answers a plain 500: no stack trace, no database message, nothing an attacker can learn from
  app.onError((_error, c) => c.json({ error: "internal" }, 500));

  return app;
}
