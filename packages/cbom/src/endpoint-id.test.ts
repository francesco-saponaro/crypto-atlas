import { describe, expect, it } from "vitest";
import { endpointId } from "./endpoint-id.js";

describe("endpointId", () => {
  it("joins host and port", () => {
    expect(endpointId("shop.example.com", 443)).toBe("shop.example.com:443");
  });

  it("checks uppercase host", () => {
    expect(endpointId("SHOP.example.com", 443)).toBe("shop.example.com:443");
  });

  it("checks spaces around host", () => {
    expect(endpointId("   shop.example.com ", 443)).toBe(
      "shop.example.com:443",
    );
  });

  it("checks trailing dot", () => {
    expect(endpointId("shop.example.com.", 443)).toBe("shop.example.com:443");
  });

  it("checks port 70000", () => {
    expect(() => endpointId("shop.example.com", 70000)).toThrow();
  });

  it("checks empty host", () => {
    expect(() => endpointId("", 443)).toThrow();
  });
});
