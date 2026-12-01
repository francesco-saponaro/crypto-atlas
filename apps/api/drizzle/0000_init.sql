CREATE TABLE "application_endpoints" (
	"application_id" uuid NOT NULL,
	"endpoint_id" text NOT NULL,
	CONSTRAINT "application_endpoints_pk" PRIMARY KEY("application_id","endpoint_id")
);
--> statement-breakpoint
CREATE TABLE "applications" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "applications_name_length" CHECK (char_length("applications"."name") between 1 and 100),
	CONSTRAINT "applications_name_trimmed" CHECK ("applications"."name" = btrim("applications"."name")),
	CONSTRAINT "applications_description_length" CHECK ("applications"."description" is null or char_length("applications"."description") <= 500)
);
--> statement-breakpoint
CREATE TABLE "certificates" (
	"fingerprint" text PRIMARY KEY NOT NULL,
	"subject" text NOT NULL,
	"key_type" text NOT NULL,
	"key_size" integer NOT NULL,
	"signature_algorithm" text NOT NULL,
	"not_after" timestamp with time zone NOT NULL,
	CONSTRAINT "certificates_fingerprint_format" CHECK ("certificates"."fingerprint" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "certificates_subject_length" CHECK (char_length("certificates"."subject") between 1 and 1024),
	CONSTRAINT "certificates_key_type" CHECK (key_type in ('RSA', 'EC', 'Ed25519')),
	CONSTRAINT "certificates_key_size_range" CHECK ("certificates"."key_size" between 1 and 16384),
	CONSTRAINT "certificates_signature_algorithm_length" CHECK (char_length("certificates"."signature_algorithm") between 1 and 128)
);
--> statement-breakpoint
CREATE TABLE "endpoint_certificates" (
	"endpoint_id" text NOT NULL,
	"certificate_fingerprint" text NOT NULL,
	"source_id" uuid NOT NULL,
	CONSTRAINT "endpoint_certificates_pk" PRIMARY KEY("endpoint_id","certificate_fingerprint","source_id")
);
--> statement-breakpoint
CREATE TABLE "endpoint_observations" (
	"source_id" uuid NOT NULL,
	"endpoint_id" text NOT NULL,
	"sensor" text NOT NULL,
	"tls_versions" text[] NOT NULL,
	"cipher_suites" text[] DEFAULT '{}' NOT NULL,
	"key_exchange_groups" text[] DEFAULT '{}' NOT NULL,
	"chain_trusted" boolean,
	CONSTRAINT "endpoint_observations_pk" PRIMARY KEY("source_id","endpoint_id","sensor"),
	CONSTRAINT "endpoint_observations_sensor" CHECK (sensor in ('tls-probe', 'nmap')),
	CONSTRAINT "endpoint_observations_tls_versions" CHECK (cardinality(tls_versions) between 1 and 5 and tls_versions <@ array['SSLv3', 'TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']::text[]),
	CONSTRAINT "endpoint_observations_cipher_suites_limit" CHECK (cardinality("endpoint_observations"."cipher_suites") <= 200),
	CONSTRAINT "endpoint_observations_groups_limit" CHECK (cardinality("endpoint_observations"."key_exchange_groups") <= 50)
);
--> statement-breakpoint
CREATE TABLE "endpoints" (
	"id" text PRIMARY KEY NOT NULL,
	"host" text NOT NULL,
	"port" integer NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "endpoints_port_range" CHECK ("endpoints"."port" between 1 and 65535),
	CONSTRAINT "endpoints_host_length" CHECK (char_length("endpoints"."host") between 1 and 253),
	CONSTRAINT "endpoints_host_clean" CHECK ("endpoints"."host" = lower("endpoints"."host") and "endpoints"."host" !~ '\s' and "endpoints"."host" !~ '\.$'),
	CONSTRAINT "endpoints_id_is_host_port" CHECK ("endpoints"."id" = "endpoints"."host" || ':' || "endpoints"."port"::text)
);
--> statement-breakpoint
CREATE TABLE "sources" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"serial_number" text NOT NULL,
	"tool_name" text NOT NULL,
	"scanned_at" timestamp with time zone NOT NULL,
	"imported_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "sources_serial_number_format" CHECK ("sources"."serial_number" ~ '^urn:uuid:[0-9a-f-]{36}$'),
	CONSTRAINT "sources_tool_name_length" CHECK (char_length("sources"."tool_name") between 1 and 100),
	CONSTRAINT "sources_scanned_before_import" CHECK ("sources"."scanned_at" <= "sources"."imported_at" + interval '1 hour')
);
--> statement-breakpoint
ALTER TABLE "application_endpoints" ADD CONSTRAINT "application_endpoints_application_fk" FOREIGN KEY ("application_id") REFERENCES "public"."applications"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "application_endpoints" ADD CONSTRAINT "application_endpoints_endpoint_fk" FOREIGN KEY ("endpoint_id") REFERENCES "public"."endpoints"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "endpoint_certificates" ADD CONSTRAINT "endpoint_certificates_endpoint_fk" FOREIGN KEY ("endpoint_id") REFERENCES "public"."endpoints"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "endpoint_certificates" ADD CONSTRAINT "endpoint_certificates_certificate_fk" FOREIGN KEY ("certificate_fingerprint") REFERENCES "public"."certificates"("fingerprint") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "endpoint_certificates" ADD CONSTRAINT "endpoint_certificates_source_fk" FOREIGN KEY ("source_id") REFERENCES "public"."sources"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "endpoint_observations" ADD CONSTRAINT "endpoint_observations_source_fk" FOREIGN KEY ("source_id") REFERENCES "public"."sources"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "endpoint_observations" ADD CONSTRAINT "endpoint_observations_endpoint_fk" FOREIGN KEY ("endpoint_id") REFERENCES "public"."endpoints"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "applications_name_unique" ON "applications" USING btree (lower("name"));--> statement-breakpoint
CREATE UNIQUE INDEX "sources_serial_number_unique" ON "sources" USING btree ("serial_number");