// CBOMs written before 1 Dec 2026 don't say which sensor made them: the TLS probe was the only sensor then.
// This adds that one missing fact, and nothing else, so those real scans can still be imported.
import type { Cbom } from "@crypto-atlas/cbom";

const LEGACY_PROBE_TOOL = "crypto-atlas-tls-probe"; // the tool name the probe wrote into its CBOMs until 1 Dec

export function upgradeLegacyProbeCbom(cbom: Cbom): Cbom {
  const tool = cbom.metadata.tools.components[0]?.name;
  if (tool !== LEGACY_PROBE_TOOL) return cbom; // anything else is left exactly as it is
  return {
    ...cbom,
    components: cbom.components.map((c) => {
      if (c.cryptoProperties.assetType !== "protocol") return c;
      if (c.properties?.some((p) => p.name === "crypto-atlas:sensor")) return c;
      return { ...c, properties: [...(c.properties ?? []), { name: "crypto-atlas:sensor", value: "tls-probe" }] };
    }),
  };
}
