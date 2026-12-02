// Stores one CBOM. Everything happens in ONE transaction: either every row goes in, or none does.
// So a half-imported scan can never exist, even if the database refuses row 3,000 of 3,001.
import { eq } from "drizzle-orm";
import type { Database } from "./db/client.js";
import { certificates, endpointCertificates, endpointObservations, endpoints, sources } from "./db/schema.js";
import type { ImportRows } from "./cbom-to-rows.js";

export type ImportResult =
  | { status: "imported"; sourceId: string; counts: Record<"endpoints" | "certificates" | "observations" | "links", number> }
  | { status: "already-imported"; sourceId: string };

export async function importRows(db: Database, rows: ImportRows): Promise<ImportResult> {
  return db.transaction(async (tx) => {
    // Safe re-imports: the same CBOM (same serial number) is stored once. Uploading it again changes nothing
    // and says so. The unique rule on serial_number backs this up if two uploads race each other.
    const existing = await tx
      .select({ id: sources.id })
      .from(sources)
      .where(eq(sources.serialNumber, rows.source.serialNumber));
    if (existing[0]) return { status: "already-imported", sourceId: existing[0].id };

    const [source] = await tx.insert(sources).values(rows.source).returning({ id: sources.id });
    if (!source) throw new Error("the database returned no source id");

    // The same server or certificate seen in an earlier scan is the same row: "do nothing" if it's already there
    if (rows.endpoints.length) await tx.insert(endpoints).values(rows.endpoints).onConflictDoNothing();
    if (rows.certificates.length) await tx.insert(certificates).values(rows.certificates).onConflictDoNothing();
    // Observations and links belong to THIS source, so they are always new
    if (rows.observations.length) {
      await tx.insert(endpointObservations).values(rows.observations.map((o) => ({ ...o, sourceId: source.id })));
    }
    if (rows.links.length) {
      await tx.insert(endpointCertificates).values(rows.links.map((l) => ({ ...l, sourceId: source.id })));
    }

    return {
      status: "imported",
      sourceId: source.id,
      counts: {
        endpoints: rows.endpoints.length,
        certificates: rows.certificates.length,
        observations: rows.observations.length,
        links: rows.links.length,
      },
    };
  });
}
