import { ScopeSchema, endpointId, type Scope } from "@crypto-atlas/cbom";

// A distinct error type, so callers (and tests) can tell "not allowed" apart from "network failed"
export class OutOfScopeError extends Error {
  constructor(id: string) {
    super(`${id} is not in scope: scanning it is not allowed`);
    this.name = "OutOfScopeError";
  }
}

// Read a scope from untrusted input (e.g. the parsed scope.json). A broken file fails loudly here,
// instead of silently meaning "allow everything".
export function loadScope(input: unknown): Scope {
  return ScopeSchema.parse(input);
}

// Throws OutOfScopeError unless host:port is listed in the scope.
// Both sides go through endpointId, so "SHOP.example.com." and "shop.example.com" are recognised as the same target.
export function assertInScope(scope: Scope, host: string, port: number): void {
  const id = endpointId(host, port);
  const allowed = scope.targets.some((target) => endpointId(target.host, target.port) === id);
  if (!allowed) throw new OutOfScopeError(id);
}
