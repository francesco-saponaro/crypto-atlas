import { describe, expect, it } from "vitest";
import { NewApplicationSchema } from "./application.js";

describe("NewApplicationSchema", () => {
  it("cleans names and server ids, and drops duplicates", () => {
    const parsed = NewApplicationSchema.parse({ name: " Shop ", endpoints: ["Shop.Example.com:443", "shop.example.com:443"] });
    expect(parsed).toEqual({ name: "Shop", endpoints: ["shop.example.com:443"] });
  });

  it("refuses an application with no servers", () => {
    expect(NewApplicationSchema.safeParse({ name: "Shop", endpoints: [] }).success).toBe(false);
  });

  it("refuses something that isn't host:port", () => {
    expect(NewApplicationSchema.safeParse({ name: "Shop", endpoints: ["shop.example.com:99999"] }).success).toBe(false);
  });

  it("refuses unknown fields", () => {
    expect(NewApplicationSchema.safeParse({ name: "Shop", endpoints: ["a.com:443"], admin: true }).success).toBe(false);
  });
});
