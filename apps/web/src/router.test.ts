import { describe, expect, it } from "vitest";
import { parseRoute, paths } from "./router";

describe("parseRoute", () => {
  it("reads every page's address", () => {
    expect(parseRoute("/")).toEqual({ page: "servers" });
    expect(parseRoute("/servers/ecc256.badssl.com%3A443")).toEqual({ page: "server", id: "ecc256.badssl.com:443" });
    expect(parseRoute("/certificates")).toEqual({ page: "certificates" });
    expect(parseRoute(`/certificates/${"a".repeat(64)}`)).toEqual({ page: "certificate", fingerprint: "a".repeat(64) });
    expect(parseRoute("/problems")).toEqual({ page: "problems" });
    expect(parseRoute("/applications")).toEqual({ page: "applications" });
    expect(parseRoute("/applications/1234")).toEqual({ page: "application", id: "1234" });
  });

  it("keeps the old /findings address working", () => {
    expect(parseRoute("/findings")).toEqual({ page: "problems" });
  });

  it("treats a malformed id or an unknown path as not found", () => {
    expect(parseRoute("/certificates/not-a-fingerprint")).toEqual({ page: "not-found" });
    expect(parseRoute("/servers/<script>")).toEqual({ page: "not-found" });
    expect(parseRoute("/admin")).toEqual({ page: "not-found" });
  });

  it("round-trips the links it makes", () => {
    expect(parseRoute(paths.server("tls-v1-0.badssl.com:1010"))).toEqual({ page: "server", id: "tls-v1-0.badssl.com:1010" });
    expect(parseRoute(paths.application("a b"))).toEqual({ page: "application", id: "a b" });
  });
});
