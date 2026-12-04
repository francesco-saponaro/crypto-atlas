// Which servers `pnpm scan` scans: every one in scope.json, or just the ones named on the command line.
// A named server goes through the same allow-list check as everything else, and is refused here, before any
// connection is opened. This is not a way around scope.json: it can only pick from what is already listed.
import { endpointId, type Scope } from "@crypto-atlas/cbom";
import { OutOfScopeError, assertInScope } from "./scope-check.js";

type Target = Scope["targets"][number];

export function pickTargets(scope: Scope, named: string[]): Target[] {
  if (named.length === 0) return scope.targets;
  return named.map((text) => {
    const match = /^(.+):(\d{1,5})$/.exec(text.trim());
    if (!match?.[1] || !match[2]) throw new Error(`Write the server as host:port, for example tls-v1-0.badssl.com:1010 (got "${text}")`);
    const host = match[1];
    const port = Number(match[2]);
    assertInScope(scope, host, port); // throws OutOfScopeError: "<host:port> is not in scope: scanning it is not allowed"
    const id = endpointId(host, port);
    const target = scope.targets.find((t) => endpointId(t.host, t.port) === id);
    if (!target) throw new OutOfScopeError(id); // can't happen after assertInScope, but never guess
    return target;
  });
}
