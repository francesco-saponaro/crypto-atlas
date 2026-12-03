// The database tables. The rule for every table: the DATABASE refuses bad data on its own,
// so even if the API code has a bug, a wrong row can't be stored. Three kinds of guard:
//   - primary keys and unique constraints: no duplicates
//   - foreign keys: no link pointing at something that doesn't exist
//   - checks: no value outside its allowed range or format
// Every constraint has a name, so an error says exactly which rule was broken.
import { sql } from "drizzle-orm";
import {
  bigint,
  boolean,
  jsonb,
  check,
  foreignKey,
  integer,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import { AUDIT_ACTIONS, AUDIT_OUTCOMES, KEY_TYPES, SENSORS, TLS_VERSIONS, sqlList } from "./allowed-values.js";

// Timestamps always carry a time zone, so "when" means the same thing on every machine
const at = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });

// ── sources: one row per uploaded CBOM (one scan run) ─────────────────────────
// Every fact in the inventory points back to the source that reported it: that is the evidence.
export const sources = pgTable(
  "sources",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    serialNumber: text("serial_number").notNull(), // the CBOM's own id, e.g. urn:uuid:3f2a...
    toolName: text("tool_name").notNull(), // who made the CBOM, e.g. "crypto-atlas"
    scannedAt: at("scanned_at").notNull(), // when the scan ran (from the CBOM)
    importedAt: at("imported_at").notNull().defaultNow(), // when we stored it
  },
  (t) => [
    // The same CBOM uploaded twice is refused here: this is what makes re-imports safe
    uniqueIndex("sources_serial_number_unique").on(t.serialNumber),
    check("sources_serial_number_format", sql`${t.serialNumber} ~ '^urn:uuid:[0-9a-f-]{36}$'`),
    check("sources_tool_name_length", sql`char_length(${t.toolName}) between 1 and 100`),
    // A scan can't come from the future (an hour of slack for clocks that are a bit off)
    check("sources_scanned_before_import", sql`${t.scannedAt} <= ${t.importedAt} + interval '1 hour'`),
  ],
);

// ── endpoints: one row per host:port, whatever sensor found it ────────────────
export const endpoints = pgTable(
  "endpoints",
  {
    id: text("id").primaryKey(), // "host:port", made by endpointId(): the same server always has the same id
    host: text("host").notNull(),
    port: integer("port").notNull(),
    firstSeenAt: at("first_seen_at").notNull().defaultNow(),
  },
  (t) => [
    check("endpoints_port_range", sql`${t.port} between 1 and 65535`),
    check("endpoints_host_length", sql`char_length(${t.host}) between 1 and 253`),
    // Same cleaning rules as endpointId(): lower case, no spaces, no trailing dot
    check("endpoints_host_clean", sql`${t.host} = lower(${t.host}) and ${t.host} !~ '\\s' and ${t.host} !~ '\\.$'`),
    // The id must really be host:port, so "Shop.com:443" and "shop.com:443" can never be two endpoints
    check("endpoints_id_is_host_port", sql`${t.id} = ${t.host} || ':' || ${t.port}::text`),
  ],
);

// ── certificates: one row per certificate, whatever server presents it ───────
export const certificates = pgTable(
  "certificates",
  {
    fingerprint: text("fingerprint").primaryKey(), // SHA-256 of the certificate: same cert, same id
    subject: text("subject").notNull(),
    keyType: text("key_type").notNull(),
    keySize: integer("key_size").notNull(),
    signatureAlgorithm: text("signature_algorithm").notNull(),
    notAfter: at("not_after").notNull(), // expiry date
  },
  (t) => [
    check("certificates_fingerprint_format", sql`${t.fingerprint} ~ '^[0-9a-f]{64}$'`), // 64 lower-case hex
    check("certificates_subject_length", sql`char_length(${t.subject}) between 1 and 1024`),
    check("certificates_key_type", sql.raw(`key_type in (${sqlList(KEY_TYPES)})`)),
    check("certificates_key_size_range", sql`${t.keySize} between 1 and 16384`),
    check("certificates_signature_algorithm_length", sql`char_length(${t.signatureAlgorithm}) between 1 and 128`),
  ],
);

// ── endpoint_observations: what ONE source's sensor saw at ONE endpoint ───────
// Both sensors' reports are kept side by side, never merged on the way in. Correlation reads them later
// and judges by the weakest. Deleting a source deletes its observations (and nothing else).
export const endpointObservations = pgTable(
  "endpoint_observations",
  {
    sourceId: uuid("source_id").notNull(),
    endpointId: text("endpoint_id").notNull(),
    sensor: text("sensor").notNull(),
    tlsVersions: text("tls_versions").array().notNull(),
    cipherSuites: text("cipher_suites").array().notNull().default(sql`'{}'`),
    keyExchangeGroups: text("key_exchange_groups").array().notNull().default(sql`'{}'`),
    chainTrusted: boolean("chain_trusted"), // null = this sensor can't tell (Nmap)
  },
  (t) => [
    // One report per source, endpoint and sensor: an upload can't count the same thing twice
    primaryKey({ name: "endpoint_observations_pk", columns: [t.sourceId, t.endpointId, t.sensor] }),
    foreignKey({ name: "endpoint_observations_source_fk", columns: [t.sourceId], foreignColumns: [sources.id] }).onDelete("cascade"),
    foreignKey({ name: "endpoint_observations_endpoint_fk", columns: [t.endpointId], foreignColumns: [endpoints.id] }).onDelete("cascade"),
    check("endpoint_observations_sensor", sql.raw(`sensor in (${sqlList(SENSORS)})`)),
    // At least one TLS version, and only real ones: "TLSv9" is refused
    check("endpoint_observations_tls_versions", sql.raw(`cardinality(tls_versions) between 1 and 5 and tls_versions <@ array[${sqlList(TLS_VERSIONS)}]::text[]`)),
    // The same limits as the zod schema, so a giant upload can't fill the table
    check("endpoint_observations_cipher_suites_limit", sql`cardinality(${t.cipherSuites}) <= 200`),
    check("endpoint_observations_groups_limit", sql`cardinality(${t.keyExchangeGroups}) <= 50`),
  ],
);

// ── endpoint_certificates: the link "this endpoint presents this certificate" ─
// This is the dependency map. Each link also says which source saw it.
export const endpointCertificates = pgTable(
  "endpoint_certificates",
  {
    endpointId: text("endpoint_id").notNull(),
    certificateFingerprint: text("certificate_fingerprint").notNull(),
    sourceId: uuid("source_id").notNull(),
  },
  (t) => [
    primaryKey({ name: "endpoint_certificates_pk", columns: [t.endpointId, t.certificateFingerprint, t.sourceId] }),
    foreignKey({ name: "endpoint_certificates_endpoint_fk", columns: [t.endpointId], foreignColumns: [endpoints.id] }).onDelete("cascade"),
    // restrict: a certificate still in use can't be deleted, so a link never points at nothing
    foreignKey({ name: "endpoint_certificates_certificate_fk", columns: [t.certificateFingerprint], foreignColumns: [certificates.fingerprint] }).onDelete("restrict"),
    foreignKey({ name: "endpoint_certificates_source_fk", columns: [t.sourceId], foreignColumns: [sources.id] }).onDelete("cascade"),
  ],
);

// ── applications: named groups of endpoints, e.g. "Shop" ─────────────────────
export const applications = pgTable(
  "applications",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    name: text("name").notNull(),
    description: text("description"),
    createdAt: at("created_at").notNull().defaultNow(),
  },
  (t) => [
    // "Shop" and "shop" are the same application: unique ignoring case
    uniqueIndex("applications_name_unique").on(sql`lower(${t.name})`),
    check("applications_name_length", sql`char_length(${t.name}) between 1 and 100`),
    check("applications_name_trimmed", sql`${t.name} = btrim(${t.name})`), // no " Shop " with spaces
    check("applications_description_length", sql`${t.description} is null or char_length(${t.description}) <= 500`),
  ],
);

// ── application_endpoints: which endpoints belong to which application ────────
export const applicationEndpoints = pgTable(
  "application_endpoints",
  {
    applicationId: uuid("application_id").notNull(),
    endpointId: text("endpoint_id").notNull(),
  },
  (t) => [
    primaryKey({ name: "application_endpoints_pk", columns: [t.applicationId, t.endpointId] }),
    // Deleting an application removes its memberships...
    foreignKey({ name: "application_endpoints_application_fk", columns: [t.applicationId], foreignColumns: [applications.id] }).onDelete("cascade"),
    // ...but an endpoint that belongs to an application can't be deleted by mistake
    foreignKey({ name: "application_endpoints_endpoint_fk", columns: [t.endpointId], foreignColumns: [endpoints.id] }).onDelete("restrict"),
  ],
);

// ── audit_log: one row for every upload attempt, accepted or refused ──────────
// Who-did-what history. It is append-only: a trigger in the migration 0002_audit_log_append_only.sql
// refuses every UPDATE and DELETE, so nobody (and no bug) can rewrite what happened.
// It never stores the uploaded content itself, only what happened and why.
export const auditLog = pgTable(
  "audit_log",
  {
    id: bigint("id", { mode: "number" }).primaryKey().generatedAlwaysAsIdentity(), // 1, 2, 3...: order is kept
    at: at("at").notNull().defaultNow(),
    action: text("action").notNull(), // what was attempted: "cbom.upload" or "application.create"
    outcome: text("outcome").notNull(), // how it ended
    serialNumber: text("serial_number"), // which CBOM, when we got far enough to know
    details: jsonb("details").notNull().default(sql`'{}'::jsonb`), // counts, or the reason it was refused
  },
  (t) => [
    check("audit_log_action", sql.raw(`action in (${sqlList(AUDIT_ACTIONS)})`)),
    check("audit_log_outcome", sql.raw(`outcome in (${sqlList(AUDIT_OUTCOMES)})`)),
    check("audit_log_serial_number_length", sql`${t.serialNumber} is null or char_length(${t.serialNumber}) <= 100`),
    check("audit_log_details_size", sql`octet_length(${t.details}::text) <= 2000`), // a reason, not a dump
  ],
);
