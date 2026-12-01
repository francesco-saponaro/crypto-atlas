// drizzle-kit reads this to turn src/db/schema.ts into plain SQL migration files in ./drizzle.
// The SQL files are committed, so anyone can read exactly what the database enforces.
import { defineConfig } from "drizzle-kit";

export default defineConfig({
  dialect: "postgresql",
  schema: "./src/db/schema.ts",
  out: "./drizzle",
  strict: true, // ask before anything that could lose data
});
