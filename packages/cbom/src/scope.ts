import { z } from "zod";

// One server we are allowed to scan, and why.
export const ScopeTargetSchema = z.strictObject({
  host: z.string().min(1).max(253), // the same limits as an endpoint's host
  port: z.number().int().min(1).max(65535), // the same limits as an endpoint's port
  reason: z.string().min(1).max(200), // who gave permission, or why it's allowed; written down, never assumed
});

// The scope: the complete list of what may be scanned. Anything not listed here is refused.
// Exact host and port pairs only, no wildcards: "*.example.com" could quietly cover far more than intended.
export const ScopeSchema = z.strictObject({
  description: z.string().min(1).max(500), // what this scope is for, e.g. "Public test servers for the demo"
  targets: z.array(ScopeTargetSchema).min(1).max(100), // at least one target; at most 100, so a scope stays reviewable
});

export type Scope = z.infer<typeof ScopeSchema>;
export type ScopeTarget = z.infer<typeof ScopeTargetSchema>;
