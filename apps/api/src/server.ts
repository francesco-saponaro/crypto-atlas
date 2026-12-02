// Starts the API on this computer: pnpm api
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import { openDatabase } from "./db/client.js";

const DATA_DIR = fileURLToPath(new URL("../../../data/pglite", import.meta.url)); // repo/data/, git-ignored
const PORT = 3000;

const { db } = await openDatabase(DATA_DIR);
// Guardrail: listen on 127.0.0.1 only, so nothing else on the network can reach the API (there's no login yet)
serve({ fetch: createApp(db).fetch, port: PORT, hostname: "127.0.0.1" });
process.stdout.write(`Crypto Atlas API on http://127.0.0.1:${PORT}\n`);
