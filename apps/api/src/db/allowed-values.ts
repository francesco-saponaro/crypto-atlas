// The fixed lists the database checks against. They must match the zod enums in @crypto-atlas/cbom;
// a test (schema.test.ts) fails if they drift apart, so the code and the database can never disagree.
// They live here as plain lists because drizzle-kit reads this folder on its own, outside the workspace.

export const TLS_VERSIONS = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"] as const;
export const KEY_TYPES = ["RSA", "EC", "Ed25519"] as const;
export const SENSORS = ["tls-probe", "nmap"] as const;
export const AUDIT_ACTIONS = ["cbom.upload", "application.create"] as const;
export const AUDIT_OUTCOMES = ["imported", "already-imported", "created", "rejected"] as const;

// Turns a list of OUR OWN constants into SQL text: 'a', 'b', 'c'.
// Only ever used on the constants above, never on user input (that would be SQL injection).
export function sqlList(values: readonly string[]): string {
  return values.map((v) => `'${v.replaceAll("'", "''")}'`).join(", ");
}
