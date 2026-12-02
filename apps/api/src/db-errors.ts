// When PostgreSQL refuses a row, it says which named rule did it. This finds that name, wherever the
// driver put it (Drizzle sometimes wraps the database's error in its own, in `cause`).
export interface DatabaseRuleError {
  code: string; // e.g. "23505" unique, "23503" foreign key, "23514" check
  rule: string; // our constraint's name, e.g. "endpoint_certificates_certificate_fk"
}

export function databaseRule(error: unknown): DatabaseRuleError | undefined {
  for (let e: unknown = error, depth = 0; e && typeof e === "object" && depth < 5; depth++) {
    const { code, constraint } = e as { code?: unknown; constraint?: unknown };
    if (typeof code === "string" && code.startsWith("23") && typeof constraint === "string") {
      return { code, rule: constraint }; // class 23 = "integrity constraint violation"
    }
    e = (e as { cause?: unknown }).cause;
  }
  return undefined;
}
