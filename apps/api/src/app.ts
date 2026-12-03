// The HTTP API: POST /api/cboms takes a CBOM upload; GET /api/endpoints shows the correlated inventory with findings.
// Every step that can refuse an upload, in order, cheapest first:
//   1. too big?            -> 413, before reading it
//   2. not JSON?           -> 415 (wrong type) or 400 (broken JSON)
//   3. not a valid CBOM?   -> 400, with what's wrong (zod)
//   4. doesn't fit together? -> 400 (a missing hash, a bad endpoint...)
//   5. database refuses?   -> 422, naming the rule; nothing is stored (one transaction)
// Every attempt, accepted or refused, gets one line in the audit log.
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { CbomSchema } from "@crypto-atlas/cbom";
import type { Database } from "./db/client.js";
import { audit } from "./audit.js";
import { UnreadableCbomError, cbomToRows } from "./cbom-to-rows.js";
import { databaseRule } from "./db-errors.js";
import { importRows } from "./import-cbom.js";
import { loadInventory } from "./inventory.js";
import { evaluate } from "./policy.js";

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
