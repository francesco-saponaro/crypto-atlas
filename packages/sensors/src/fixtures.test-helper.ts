import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";

// Read a file from test-fixtures/, next to src/. import.meta.url makes the path work wherever the tests run from.
export function fixture(name: string): Buffer {
  return readFileSync(new URL(`../test-fixtures/${name}`, import.meta.url));
}

// A certificate fixture as raw DER bytes: the format the TLS socket hands us
export function fixtureDer(name: string): Buffer {
  return new X509Certificate(fixture(name)).raw;
}
