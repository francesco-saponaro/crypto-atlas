// Writes one line to the audit log. Called for EVERY write attempt (uploads, new applications), accepted or refused, and always OUTSIDE the
// upload's transaction: a refused upload is rolled back, but the record that it was refused must stay.
import type { Database } from "./db/client.js";
import { auditLog } from "./db/schema.js";

export interface AuditEntry {
  action?: "cbom.upload" | "application.create"; // what was attempted (default: an upload)
  outcome: "imported" | "already-imported" | "created" | "rejected";
  serialNumber?: string | undefined;
  details: Record<string, string | number>; // counts or a short reason: never the uploaded content
}

export async function audit(db: Database, entry: AuditEntry): Promise<void> {
  await db.insert(auditLog).values({
    action: entry.action ?? "cbom.upload",
    outcome: entry.outcome,
    serialNumber: entry.serialNumber ?? null,
    details: entry.details,
  });
}
