import type { Certificate, Endpoint, TlsVersion } from "@crypto-atlas/cbom";

// Which sensor produced a report. Kept on everything, so the inventory knows who saw what.
export type SensorName = "tls-probe" | "nmap";

// What one sensor saw at one TLS version.
export interface SensorVersion {
  version: TlsVersion;
  cipherSuites: string[]; // the probe: the one the server picked; Nmap: every one it accepts
  keyExchangeGroups: string[]; // normalised names (normalizeGroup)
}

// One sensor's report on one endpoint: the shape every sensor is turned into before it becomes CBOM.
export interface SensorResult {
  sensor: SensorName;
  endpoint: Endpoint;
  versions: SensorVersion[];
  certificates: Certificate[]; // Nmap's ssl-enum-ciphers gives none: certificates come from the probe
  chainTrusted?: boolean; // only the probe can tell
  warnings?: string[]; // e.g. Nmap's "64-bit block cipher 3DES vulnerable to SWEET32 attack"
}
