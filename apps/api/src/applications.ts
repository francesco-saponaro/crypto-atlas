// Applications: named groups of servers, e.g. "Shop" = shop.example.com:443 + api.shop.example.com:443.
import { asc, eq } from "drizzle-orm";
import type { NewApplication } from "@crypto-atlas/cbom";
import type { Database } from "./db/client.js";
import { applicationEndpoints, applications } from "./db/schema.js";

// The application and its servers go in together, in one transaction: never an application with half its list
export async function createApplication(db: Database, input: NewApplication): Promise<string> {
  return db.transaction(async (tx) => {
    const [created] = await tx
      .insert(applications)
      .values({ name: input.name, description: input.description ?? null })
      .returning({ id: applications.id });
    if (!created) throw new Error("the database returned no application id");
    await tx.insert(applicationEndpoints).values(input.endpoints.map((id) => ({ applicationId: created.id, endpointId: id })));
    return created.id;
  });
}

export interface ApplicationRow {
  id: string;
  name: string;
  description: string | null;
  endpointIds: string[];
}

export async function listApplications(db: Database): Promise<ApplicationRow[]> {
  const rows = await db
    .select({ id: applications.id, name: applications.name, description: applications.description, endpointId: applicationEndpoints.endpointId })
    .from(applications)
    .innerJoin(applicationEndpoints, eq(applicationEndpoints.applicationId, applications.id))
    .orderBy(asc(applications.name), asc(applicationEndpoints.endpointId));
  const byId = new Map<string, ApplicationRow>();
  for (const r of rows) {
    const app = byId.get(r.id) ?? { id: r.id, name: r.name, description: r.description, endpointIds: [] };
    app.endpointIds.push(r.endpointId);
    byId.set(r.id, app);
  }
  return [...byId.values()];
}
