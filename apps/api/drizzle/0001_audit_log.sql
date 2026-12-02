CREATE TABLE "audit_log" (
	"id" bigint PRIMARY KEY GENERATED ALWAYS AS IDENTITY (sequence name "audit_log_id_seq" INCREMENT BY 1 MINVALUE 1 MAXVALUE 9223372036854775807 START WITH 1 CACHE 1),
	"at" timestamp with time zone DEFAULT now() NOT NULL,
	"action" text NOT NULL,
	"outcome" text NOT NULL,
	"serial_number" text,
	"details" jsonb DEFAULT '{}'::jsonb NOT NULL,
	CONSTRAINT "audit_log_action" CHECK ("audit_log"."action" in ('cbom.upload')),
	CONSTRAINT "audit_log_outcome" CHECK (outcome in ('imported', 'already-imported', 'rejected')),
	CONSTRAINT "audit_log_serial_number_length" CHECK ("audit_log"."serial_number" is null or char_length("audit_log"."serial_number") <= 100),
	CONSTRAINT "audit_log_details_size" CHECK (octet_length("audit_log"."details"::text) <= 2000)
);
