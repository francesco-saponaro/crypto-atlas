import { XMLParser } from "fast-xml-parser"; // reads XML into plain objects; no dependencies of its own
import { EndpointSchema, TlsVersionSchema, endpointId, normalizeGroup, type TlsVersion } from "@crypto-atlas/cbom";
import type { SensorResult, SensorVersion } from "./sensor-result.js";

// Guardrail: Nmap's XML is a file from outside, so treat it as untrusted. A real report is under 100 KB;
// anything over 5 MB is refused before we even try to read it.
const MAX_XML_BYTES = 5 * 1024 * 1024;

// What the parser says about one target: either the TLS data, or a clear "Nmap got no TLS data" and why.
// A discriminated union: check `status` first, and TypeScript knows which fields exist.
export type NmapTargetResult =
  | { status: "ok"; result: SensorResult; server?: string }
  | { status: "no-tls-data"; endpoint: string; reason: string };

const parser = new XMLParser({
  ignoreAttributes: false, // Nmap keeps most of its data in attributes, e.g. <port portid="443">
  attributeNamePrefix: "@", // so an attribute reads as obj["@portid"]
  processEntities: false, // guardrail: never expand entities, so a crafted file can't blow up in memory
  // These tags can appear once or many times; always give us a list, so the code has one shape to handle
  isArray: (name) => ["host", "hostname", "port", "script", "table", "elem"].includes(name),
});

// A small helper type for "some object we read from the XML, shape not trusted yet"
type Node = Record<string, unknown>;

const asList = (value: unknown): Node[] => (Array.isArray(value) ? (value as Node[]) : []);
const text = (value: unknown): string => (typeof value === "string" ? value : typeof value === "number" ? String(value) : "");

// An <elem>: either plain text, or { "@key": "name", "#text": "TLS_..." }
function elemText(elem: unknown): string {
  if (typeof elem === "string") return elem;
  if (elem && typeof elem === "object") return text((elem as Node)["#text"]);
  return "";
}

function elemByKey(node: Node, key: string): string | undefined {
  const found = asList(node["elem"]).find((e) => typeof e === "object" && (e as Node)["@key"] === key);
  return found ? elemText(found) : undefined;
}

function tableByKey(node: Node, key: string): Node | undefined {
  return asList(node["table"]).find((t) => t["@key"] === key);
}

// Read the ssl-enum-ciphers script: one table per TLS version, each with its ciphers and their key exchange.
function readTlsVersions(script: Node): { versions: SensorVersion[]; warnings: string[] } {
  const versions: SensorVersion[] = [];
  const warnings: string[] = [];
  for (const table of asList(script["table"])) {
    const parsed = TlsVersionSchema.safeParse(table["@key"]); // only the TLS versions we know
    if (!parsed.success) continue;
    const version: TlsVersion = parsed.data;

    const cipherSuites: string[] = [];
    const groups = new Set<string>();
    for (const cipher of asList(tableByKey(table, "ciphers")?.["table"])) {
      const name = elemByKey(cipher, "name");
      if (name) cipherSuites.push(name);
      const group = normalizeGroup(elemByKey(cipher, "kex_info") ?? ""); // "secp256r1", "dh 1024", "rsa 2048"...
      if (group) groups.add(group);
    }
    for (const w of asList(tableByKey(table, "warnings")?.["elem"])) {
      const warning = elemText(w);
      if (warning) warnings.push(`${version}: ${warning}`);
    }
    if (cipherSuites.length > 0) versions.push({ version, cipherSuites, keyExchangeGroups: [...groups] });
  }
  return { versions, warnings };
}

// The public function: Nmap's XML in, one result per scanned port out.
export function parseNmapXml(xml: string): NmapTargetResult[] {
  if (Buffer.byteLength(xml, "utf8") > MAX_XML_BYTES) throw new Error("Nmap XML is larger than 5 MB");
  const doc = parser.parse(xml) as Node;
  const run = doc["nmaprun"] as Node | undefined;
  if (!run) throw new Error("Not an Nmap XML report"); // fail loudly on the wrong kind of file

  const out: NmapTargetResult[] = [];
  for (const host of asList(run["host"])) {
    // The name we asked Nmap to scan is the hostname with type="user"; fall back to the IP address
    const hostnames = asList((host["hostnames"] as Node | undefined)?.["hostname"]);
    const asked = hostnames.find((h) => h["@type"] === "user") ?? hostnames[0];
    const address = asList(host["address"]).length ? undefined : (host["address"] as Node | undefined);
    const hostName = text(asked?.["@name"]) || text(address?.["@addr"]);

    for (const port of asList((host["ports"] as Node | undefined)?.["port"])) {
      const portNumber = Number(port["@portid"]);
      const id = endpointId(hostName, portNumber); // also validates the host and port Nmap wrote
      const state = text((port["state"] as Node | undefined)?.["@state"]);
      const service = (port["service"] as Node | undefined) ?? {};
      const script = asList(port["script"]).find((s) => s["@id"] === "ssl-enum-ciphers");

      if (state !== "open") {
        out.push({ status: "no-tls-data", endpoint: id, reason: `port ${state || "unknown"}` });
        continue;
      }
      const { versions, warnings } = script ? readTlsVersions(script) : { versions: [], warnings: [] };
      if (versions.length === 0) {
        // Real scans are imperfect: say so plainly instead of inventing results
        const why = script ? "ssl-enum-ciphers found no TLS versions" : `no ssl-enum-ciphers output (service: ${text(service["@name"]) || "unknown"})`;
        out.push({ status: "no-tls-data", endpoint: id, reason: why });
        continue;
      }

      const [host_, portText] = [id.slice(0, id.lastIndexOf(":")), id.slice(id.lastIndexOf(":") + 1)];
      // Checked against the shared schema before it leaves the parser, like the probe's output
      const endpoint = EndpointSchema.parse({
        host: host_,
        port: Number(portText),
        tlsVersions: versions.map((v) => v.version),
        cipherSuites: [...new Set(versions.flatMap((v) => v.cipherSuites))].slice(0, 200),
        keyExchangeGroups: [...new Set(versions.flatMap((v) => v.keyExchangeGroups))],
        certificateFingerprints: [], // ssl-enum-ciphers doesn't say which certificate: the probe does
      });
      const server = [text(service["@product"]), text(service["@version"])].filter(Boolean).join(" ");
      const result: SensorResult = { sensor: "nmap", endpoint, versions, certificates: [], warnings };
      out.push(server ? { status: "ok", result, server } : { status: "ok", result });
    }
  }
  return out;
}
