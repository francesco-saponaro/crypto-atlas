import { describe, expect, it } from "vitest";
import { nmapArgs } from "./nmap-args.js";

describe("nmapArgs", () => {
  it("scans only the one port in scope", () => {
    const args = nmapArgs("shop.example.com", 443, "out.xml");
    expect(args[args.indexOf("-p") + 1]).toBe("443");
  });

  it("passes a hostile host name as ONE argument, never as extra commands", () => {
    const hostile = "example.com; rm -rf /";
    const args = nmapArgs(hostile, 443, "out.xml");
    expect(args.at(-1)).toBe(hostile); // the whole string is one item: Nmap would just fail to resolve it
    expect(args).not.toContain("rm");
  });

  it("writes XML to the file it is given", () => {
    const args = nmapArgs("shop.example.com", 443, "runs/x.xml");
    expect(args[args.indexOf("-oX") + 1]).toBe("runs/x.xml");
  });
});
