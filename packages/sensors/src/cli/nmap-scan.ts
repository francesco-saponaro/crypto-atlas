// The Nmap sensor's real run: `pnpm nmap` runs Nmap on every target in scope.json and saves its XML output to runs/.
// Like `pnpm scan`, it only runs when someone types the command; CI never touches the internet.
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { promisify } from "node:util";
import { endpointId } from "@crypto-atlas/cbom";
import { nmapArgs } from "../nmap-args.js";
import { assertInScope, loadScope } from "../scope-check.js";

const run = promisify(execFile);

const say = (line: string): void => {
  process.stdout.write(`${line}\n`);
};

// Where Nmap is: an explicit NMAP_PATH wins, then the default Windows install folder, then plain "nmap" on the PATH.
function findNmap(): string {
  const fromEnv = process.env["NMAP_PATH"];
  if (fromEnv) return fromEnv;
  const windowsDefault = "C:\\Program Files (x86)\\Nmap\\nmap.exe";
  if (existsSync(windowsDefault)) return windowsDefault;
  return "nmap";
}

async function main(): Promise<void> {
  const scope = loadScope(JSON.parse(readFileSync("scope.json", "utf8"))); // a broken scope file stops here
  const nmap = findNmap();
  const folder = `runs/${new Date().toISOString().slice(0, 10)}-nmap`;
  mkdirSync(folder, { recursive: true });

  say(`Running Nmap on ${scope.targets.length} targets from scope.json, one at a time\n`);
  let done = 0;

  for (const target of scope.targets) {
    const id = endpointId(target.host, target.port);
    assertInScope(scope, target.host, target.port); // the same allow-list check as the probe
    const file = `${folder}/${id.replace(":", "_")}.xml`;
    say(`${id} ...`);
    try {
      // A time limit per target (5 minutes), so one slow server can't hang the whole scan
      await run(nmap, nmapArgs(target.host, target.port, file), { timeout: 300_000, windowsHide: true });
      say(`  saved ${file}`);
      done++;
    } catch (error) {
      // One failed target is reported, and the scan carries on
      say(`  FAILED: ${error instanceof Error ? error.message.split("\n")[0] : String(error)}`);
    }
  }

  say(`\n${done} of ${scope.targets.length} targets scanned. XML in ${folder}/`);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
