import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { CbomSchema } from "@crypto-atlas/cbom";
import { upgradeLegacyProbeCbom } from "./legacy.js";
import { cbomToRows } from "./cbom-to-rows.js";

// The real probe run from 30 Nov 2026, written before CBOMs named their sensor
const legacy = CbomSchema.parse(JSON.parse(readFileSync(new URL("../../../runs/2026-11-30-probe.cbom.json", import.meta.url), "utf8")));

describe("upgradeLegacyProbeCbom", () => {
  it("makes the real 30 Nov scan readable, naming the TLS probe as its sensor", () => {
    const rows = cbomToRows(upgradeLegacyProbeCbom(legacy));
    expect(rows.observations.every((o) => o.sensor === "tls-probe")).toBe(true);
    expect(rows.endpoints).toHaveLength(8);
  });

  it("stores the probe's old OpenSSL group name in the shared spelling", () => {
    const rows = cbomToRows(upgradeLegacyProbeCbom(legacy));
    const groups = rows.observations.flatMap((o) => o.keyExchangeGroups);
    expect(groups).not.toContain("prime256v1");
    expect(groups).toContain("secp256r1");
  });

  it("leaves a CBOM from any other tool untouched", () => {
    const other = { ...legacy, metadata: { ...legacy.metadata, tools: { components: [{ type: "application" as const, name: "crypto-atlas", version: "0.1.0" }] } } };
    expect(upgradeLegacyProbeCbom(other)).toBe(other);
  });
});
