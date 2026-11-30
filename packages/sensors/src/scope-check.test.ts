import { describe, expect, it } from "vitest";
import { OutOfScopeError, assertInScope, loadScope } from "./scope-check.js";

const scope = loadScope({
  description: "Test scope",
  targets: [{ host: "shop.example.com", port: 443, reason: "our own test server" }],
});

describe("assertInScope", () => {
  it("allows a listed target", () => {
    expect(() => assertInScope(scope, "shop.example.com", 443)).not.toThrow();
  });

  it("allows a listed target however it's written", () => {
    expect(() => assertInScope(scope, " SHOP.example.com. ", 443)).not.toThrow();
  });

  it("refuses a host that isn't listed", () => {
    expect(() => assertInScope(scope, "bank.example.com", 443)).toThrow(OutOfScopeError);
  });

  it("refuses a listed host on a port that isn't listed", () => {
    expect(() => assertInScope(scope, "shop.example.com", 22)).toThrow(OutOfScopeError);
  });
});

describe("loadScope", () => {
  it("refuses a broken scope file instead of allowing everything", () => {
    expect(() => loadScope({ targets: "everything" })).toThrow();
  });
});
