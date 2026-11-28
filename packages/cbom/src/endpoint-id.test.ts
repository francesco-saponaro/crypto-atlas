import { describe, expect, it } from "vitest";
import { endpointId } from "./endpoint-id.js";

describe("endpointId", () => {
  it("joins host and port", () => {
    expect(endpointId("shop.example.com", 443)).toBe("shop.example.com:443");
  });

  // your five tests here:
  // - uppercase host       → same id in lowercase
  // - spaces around host   → spaces removed
  // - trailing dot         → dot removed
  // - port 70000           → throws
  // - empty host           → throws
});
