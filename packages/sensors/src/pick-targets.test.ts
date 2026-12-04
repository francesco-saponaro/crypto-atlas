import { describe, expect, it } from "vitest";
import { pickTargets } from "./pick-targets.js";
import { OutOfScopeError, loadScope } from "./scope-check.js";

const scope = loadScope({
  description: "Test scope",
  targets: [
    { host: "shop.example.com", port: 443, reason: "our own test server" },
    { host: "api.shop.example.com", port: 8443, reason: "our own API" },
  ],
});

describe("pickTargets: which servers `pnpm scan` will scan", () => {
  it("scans every server in scope.json when no server is named", () => {
    expect(pickTargets(scope, []).map((t) => t.host)).toEqual(["shop.example.com", "api.shop.example.com"]);
  });

  it("scans just the named server when it is in scope.json", () => {
    expect(pickTargets(scope, ["api.shop.example.com:8443"])).toEqual([scope.targets[1]]);
  });

  it("refuses a server that isn't in scope.json, before anything connects to it", () => {
    expect(() => pickTargets(scope, ["bank.example.com:443"])).toThrow(OutOfScopeError);
    expect(() => pickTargets(scope, ["bank.example.com:443"])).toThrow("bank.example.com:443 is not in scope: scanning it is not allowed");
  });

  it("refuses a listed host on a port that isn't listed", () => {
    expect(() => pickTargets(scope, ["shop.example.com:22"])).toThrow(OutOfScopeError);
  });

  it("asks for host:port when the port is missing or isn't a number", () => {
    expect(() => pickTargets(scope, ["shop.example.com"])).toThrow("Write the server as host:port");
    expect(() => pickTargets(scope, ["shop.example.com:https"])).toThrow("Write the server as host:port");
  });
});
