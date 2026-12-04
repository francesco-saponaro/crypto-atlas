// The parts of `pnpm demo`, kept apart from the script that runs them so they can be tested without starting anything.
import { posix } from "node:path";

const { join } = posix; // forward slashes on every system: Node accepts them on Windows too, and the tests read the same everywhere

export interface DemoStep {
  name: "seed" | "api" | "web";
  command: string; // always this same Node: no shell in between, so stopping the demo really stops each part
  args: string[];
  cwd: string;
  // "exit": wait until it has finished (the seed). A URL: wait until that address answers (the servers).
  waitFor: "exit" | string;
}

export const API_URL = "http://127.0.0.1:3000/api/endpoints";
export const WEB_URL = "http://127.0.0.1:5173/";

// The order matters. The seed opens the database file itself, and that file may only be open in one program at a
// time, so the seed must finish and close it before the API opens it.
export function demoSteps(root: string, node: string): DemoStep[] {
  return [
    { name: "seed", command: node, args: ["--import", "tsx", join(root, "apps/api/src/cli/seed.ts")], cwd: root, waitFor: "exit" },
    { name: "api", command: node, args: ["--import", "tsx", join(root, "apps/api/src/server.ts")], cwd: root, waitFor: API_URL },
    // Vite's own start script, run with Node directly (what `pnpm web` runs, minus the shell)
    { name: "web", command: node, args: [join(root, "apps/web/node_modules/vite/bin/vite.js")], cwd: join(root, "apps/web"), waitFor: WEB_URL },
  ];
}

// Ask the address again and again until it answers, or give up after timeoutMs. Any answer counts: it's up.
export async function waitUntilUp(
  url: string,
  { timeoutMs, intervalMs = 250, fetchFn = fetch }: { timeoutMs: number; intervalMs?: number; fetchFn?: (url: string) => Promise<Response> },
): Promise<boolean> {
  const giveUpAt = Date.now() + timeoutMs;
  for (;;) {
    try {
      await fetchFn(url);
      return true;
    } catch {
      if (Date.now() >= giveUpAt) return false;
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }
}
