// Opens the database and brings its tables up to date.
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { PGlite } from "@electric-sql/pglite"; // real PostgreSQL, compiled to WebAssembly: nothing to install
import { drizzle } from "drizzle-orm/pglite";
import { migrate } from "drizzle-orm/pglite/migrator";
import * as schema from "./schema.js";

// The committed SQL migrations, apps/api/drizzle/
const MIGRATIONS = fileURLToPath(new URL("../../drizzle", import.meta.url));

// dataDir: a folder to keep the data in; leave it out for an in-memory database (what the tests use)
export async function openDatabase(dataDir?: string) {
  if (dataDir) mkdirSync(dataDir, { recursive: true }); // first run: create the folder (PGlite won't)
  const client = dataDir ? new PGlite(dataDir) : new PGlite();
  const db = drizzle({ client, schema });
  await migrate(db, { migrationsFolder: MIGRATIONS }); // runs only the migrations not applied yet
  return { db, client };
}

export type Database = Awaited<ReturnType<typeof openDatabase>>["db"];
