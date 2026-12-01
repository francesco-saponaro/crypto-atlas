import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { KeyTypeSchema, TlsVersionSchema } from "@crypto-atlas/cbom";
import { openDatabase } from "./client.js";
import { KEY_TYPES, TLS_VERSIONS } from "./allowed-values.js";

// These tests write RAW SQL, skipping all our TypeScript and zod checks, the way a buggy bit of code would.
// Each one proves the database itself refuses the bad row, and names the rule that refused it.

let client: PGlite;
beforeAll(async () => {
  ({ client } = await openDatabase()); // a fresh in-memory PostgreSQL with all migrations applied
});
afterAll(async () => {
  await client.close();
});
beforeEach(async () => {
  // Empty every table between tests, so no test depends on another
  await client.exec(
    "truncate sources, endpoints, certificates, endpoint_observations, endpoint_certificates, applications, application_endpoints cascade",
  );
});

const FP = "a".repeat(64); // a well-formed fingerprint
const SOURCE = "11111111-1111-1111-1111-111111111111";

// Good rows, so each test only has to break one thing
async function addEndpoint(host = "shop.example.com", port = 443) {
  await client.query("insert into endpoints (id, host, port) values ($1, $2, $3)", [`${host}:${port}`, host, port]);
}
async function addSource(id = SOURCE, serial = "urn:uuid:3f2a1c9e-0000-4000-8000-000000000001") {
  await client.query("insert into sources (id, serial_number, tool_name, scanned_at) values ($1, $2, 'crypto-atlas', now())", [id, serial]);
}
async function addCertificate(fingerprint = FP) {
  await client.query(
    "insert into certificates (fingerprint, subject, key_type, key_size, signature_algorithm, not_after) values ($1, 'CN=shop', 'RSA', 2048, 'sha256WithRSAEncryption', now())",
    [fingerprint],
  );
}

describe("the database's own lists", () => {
  it("allow exactly the same TLS versions and key types as the zod schemas", () => {
    expect([...TLS_VERSIONS]).toEqual(TlsVersionSchema.options);
    expect([...KEY_TYPES]).toEqual(KeyTypeSchema.options);
  });
});

describe("endpoints", () => {
  it("stores a good endpoint", async () => {
    await addEndpoint();
    const { rows } = await client.query("select id from endpoints");
    expect(rows).toEqual([{ id: "shop.example.com:443" }]);
  });

  it("refuses the same endpoint twice", async () => {
    await addEndpoint();
    await expect(addEndpoint()).rejects.toThrow("endpoints_pkey");
  });

  it("refuses a port out of range", async () => {
    await expect(addEndpoint("shop.example.com", 70000)).rejects.toThrow("endpoints_port_range");
  });

  it("refuses a host in capitals, so one server can't appear twice", async () => {
    await expect(addEndpoint("Shop.example.com")).rejects.toThrow("endpoints_host_clean");
  });

  it("refuses an id that isn't really host:port", async () => {
    const bad = client.query("insert into endpoints (id, host, port) values ('other.com:443', 'shop.example.com', 443)");
    await expect(bad).rejects.toThrow("endpoints_id_is_host_port");
  });
});

describe("certificates", () => {
  it("refuses a fingerprint that isn't 64 lower-case hex characters", async () => {
    await expect(addCertificate("ABC")).rejects.toThrow("certificates_fingerprint_format");
  });

  it("refuses an unknown key type", async () => {
    const bad = client.query(
      "insert into certificates (fingerprint, subject, key_type, key_size, signature_algorithm, not_after) values ($1, 'CN=x', 'DSA', 2048, 'x', now())",
      [FP],
    );
    await expect(bad).rejects.toThrow("certificates_key_type");
  });

  it("refuses a zero key size", async () => {
    const bad = client.query(
      "insert into certificates (fingerprint, subject, key_type, key_size, signature_algorithm, not_after) values ($1, 'CN=x', 'RSA', 0, 'x', now())",
      [FP],
    );
    await expect(bad).rejects.toThrow("certificates_key_size_range");
  });
});

describe("sources", () => {
  it("refuses the same CBOM uploaded twice", async () => {
    await addSource();
    await expect(addSource("22222222-2222-2222-2222-222222222222")).rejects.toThrow("sources_serial_number_unique");
  });

  it("refuses a scan from the future", async () => {
    const bad = client.query(
      "insert into sources (serial_number, tool_name, scanned_at) values ('urn:uuid:3f2a1c9e-0000-4000-8000-000000000009', 'x', now() + interval '1 day')",
    );
    await expect(bad).rejects.toThrow("sources_scanned_before_import");
  });
});

describe("endpoint_observations", () => {
  it("refuses a report about an endpoint that doesn't exist", async () => {
    await addSource();
    const bad = client.query("insert into endpoint_observations (source_id, endpoint_id, sensor, tls_versions) values ($1, 'ghost.com:443', 'nmap', '{TLSv1.2}')", [SOURCE]);
    await expect(bad).rejects.toThrow("endpoint_observations_endpoint_fk");
  });

  it("refuses an unknown TLS version", async () => {
    await addSource();
    await addEndpoint();
    const bad = client.query("insert into endpoint_observations (source_id, endpoint_id, sensor, tls_versions) values ($1, 'shop.example.com:443', 'nmap', '{TLSv9}')", [SOURCE]);
    await expect(bad).rejects.toThrow("endpoint_observations_tls_versions");
  });

  it("refuses an unknown sensor", async () => {
    await addSource();
    await addEndpoint();
    const bad = client.query("insert into endpoint_observations (source_id, endpoint_id, sensor, tls_versions) values ($1, 'shop.example.com:443', 'telepathy', '{TLSv1.2}')", [SOURCE]);
    await expect(bad).rejects.toThrow("endpoint_observations_sensor");
  });

  it("keeps the probe's and Nmap's reports on the same endpoint side by side", async () => {
    await addSource();
    await addEndpoint();
    for (const sensor of ["tls-probe", "nmap"]) {
      await client.query("insert into endpoint_observations (source_id, endpoint_id, sensor, tls_versions) values ($1, 'shop.example.com:443', $2, '{TLSv1.2}')", [SOURCE, sensor]);
    }
    const { rows } = await client.query("select sensor from endpoint_observations order by sensor");
    expect(rows).toEqual([{ sensor: "nmap" }, { sensor: "tls-probe" }]);
  });
});

describe("endpoint_certificates (the dependency map)", () => {
  it("refuses a link to a certificate that doesn't exist", async () => {
    await addSource();
    await addEndpoint();
    const bad = client.query("insert into endpoint_certificates values ('shop.example.com:443', $1, $2)", [FP, SOURCE]);
    await expect(bad).rejects.toThrow("endpoint_certificates_certificate_fk");
  });

  it("refuses to delete a certificate that an endpoint still presents", async () => {
    await addSource();
    await addEndpoint();
    await addCertificate();
    await client.query("insert into endpoint_certificates values ('shop.example.com:443', $1, $2)", [FP, SOURCE]);
    await expect(client.query("delete from certificates")).rejects.toThrow("endpoint_certificates_certificate_fk");
  });
});

describe("applications", () => {
  it("refuses two applications whose names differ only in case", async () => {
    await client.query("insert into applications (name) values ('Shop')");
    await expect(client.query("insert into applications (name) values ('shop')")).rejects.toThrow("applications_name_unique");
  });

  it("refuses a name with spaces around it", async () => {
    await expect(client.query("insert into applications (name) values (' Shop ')")).rejects.toThrow("applications_name_trimmed");
  });

  it("refuses to delete an endpoint that still belongs to an application", async () => {
    await addEndpoint();
    const { rows } = await client.query<{ id: string }>("insert into applications (name) values ('Shop') returning id");
    await client.query("insert into application_endpoints values ($1, 'shop.example.com:443')", [rows[0]?.id]);
    await expect(client.query("delete from endpoints")).rejects.toThrow("application_endpoints_endpoint_fk");
  });
});
