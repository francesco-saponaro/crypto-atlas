import { describe, expect, it } from "vitest";
import { ScopeSchema } from "./scope.js";

const valid = {
  description: "Public test servers for the demo",
  targets: [{ host: "tls-v1-0.badssl.com", port: 1010, reason: "badssl.com is run for exactly this kind of testing" }],
};

describe("ScopeSchema", () => {
  it("accepts a scope with a reason for every target", () => {
    expect(ScopeSchema.safeParse(valid).success).toBe(true);
  });

  it("rejects an empty scope, so 'no targets' can never mean 'anything goes'", () => {
    expect(ScopeSchema.safeParse({ ...valid, targets: [] }).success).toBe(false);
  });

  it("rejects a target without a reason", () => {
    const target = { host: "example.com", port: 443 };
    expect(ScopeSchema.safeParse({ ...valid, targets: [target] }).success).toBe(false);
  });

  it("rejects a target with a bad port", () => {
    const target = { host: "example.com", port: 0, reason: "test" };
    expect(ScopeSchema.safeParse({ ...valid, targets: [target] }).success).toBe(false);
  });

  it("rejects unknown fields, such as an attempt to add an 'allowAll' switch", () => {
    expect(ScopeSchema.safeParse({ ...valid, allowAll: true }).success).toBe(false);
  });
});
