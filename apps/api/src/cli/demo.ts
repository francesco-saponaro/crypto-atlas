// pnpm demo: the whole demo from a fresh clone, in one command.
// It loads the saved scans in runs/, starts the API, starts the web app, waits until both answer, and prints the link.
// Ctrl+C stops everything. Nothing here scans the internet: the demo only shows scans already saved in runs/.
import { spawn, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import { API_URL, WEB_URL, demoSteps, waitUntilUp } from "./demo-steps.js";

const ROOT = fileURLToPath(new URL("../../../../", import.meta.url)); // the repository root
const say = (line: string) => process.stdout.write(`${line}\n`);
const running: ChildProcess[] = [];

function stopAll(code: number): never {
  for (const child of running) child.kill();
  process.exit(code);
}
process.on("SIGINT", () => {
  say("\nStopping the demo…");
  stopAll(0);
});

// Something already on the demo's ports (an earlier `pnpm api` or `pnpm web`) would hold the database or the port
for (const url of [API_URL, WEB_URL]) {
  if (await waitUntilUp(url, { timeoutMs: 0 })) {
    say(`Something is already running on ${new URL(url).host}. Stop it (Ctrl+C in its terminal), then run pnpm demo again.`);
    process.exit(1);
  }
}

for (const step of demoSteps(ROOT, process.execPath)) {
  say(`▸ ${step.name === "seed" ? "Loading the saved scans from runs/" : step.name === "api" ? "Starting the API" : "Starting the web app"}…`);
  const child = spawn(step.command, step.args, { cwd: step.cwd, stdio: step.name === "seed" ? "inherit" : "ignore", windowsHide: true });

  if (step.waitFor === "exit") {
    const code = await new Promise<number | null>((resolve) => child.on("exit", resolve));
    if (code !== 0) {
      say(`The ${step.name} step failed (exit code ${code}). See the lines above.`);
      stopAll(1);
    }
    continue;
  }

  running.push(child);
  child.on("exit", (code) => {
    say(`The ${step.name} stopped unexpectedly (exit code ${code}). Run pnpm ${step.name} on its own to see why.`);
    stopAll(1);
  });
  if (!(await waitUntilUp(step.waitFor, { timeoutMs: 60_000 }))) {
    say(`The ${step.name} didn't answer within a minute. Run pnpm ${step.name} on its own to see why.`);
    stopAll(1);
  }
}

say("");
say(`Crypto Atlas is ready: open ${WEB_URL}`);
say("Press Ctrl+C to stop it.");
