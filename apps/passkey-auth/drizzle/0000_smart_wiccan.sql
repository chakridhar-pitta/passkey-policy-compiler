CREATE TABLE "audit_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid,
	"event_type" text NOT NULL,
	"outcome" text NOT NULL,
	"credential_id" uuid,
	"session_id" uuid,
	"request_id" text NOT NULL,
	"ip_hmac" text NOT NULL,
	"metadata" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "audit_events_outcome_check" CHECK ("audit_events"."outcome" IN ('success', 'failure', 'blocked'))
);
--> statement-breakpoint
CREATE TABLE "opaque_sessions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"token_hash" text NOT NULL,
	"credential_id" uuid,
	"auth_time" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"absolute_expires_at" timestamp with time zone NOT NULL,
	"revoked_at" timestamp with time zone,
	"ip_hmac" text NOT NULL,
	"user_agent_hash" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "opaque_sessions_token_hash_unique" UNIQUE("token_hash"),
	CONSTRAINT "opaque_sessions_token_hash_len_check" CHECK (char_length("opaque_sessions"."token_hash") >= 64)
);
--> statement-breakpoint
CREATE TABLE "rate_limit_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"bucket_key" text NOT NULL,
	"action" text NOT NULL,
	"actor_hash" text NOT NULL,
	"attempt_count" integer DEFAULT 1 NOT NULL,
	"window_start" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"blocked_until" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "rate_limit_events_bucket_key_unique" UNIQUE("bucket_key"),
	CONSTRAINT "rate_limit_events_attempt_count_check" CHECK ("rate_limit_events"."attempt_count" >= 0)
);
--> statement-breakpoint
CREATE TABLE "recovery_codes" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"code_hash" text NOT NULL,
	"batch_version" integer DEFAULT 1 NOT NULL,
	"expires_at" timestamp with time zone,
	"used_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "recovery_codes_code_hash_unique" UNIQUE("code_hash"),
	CONSTRAINT "recovery_codes_hash_len_check" CHECK (char_length("recovery_codes"."code_hash") >= 64)
);
--> statement-breakpoint
CREATE TABLE "users" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"handle" text NOT NULL,
	"webauthn_user_id" text NOT NULL,
	"display_name" text NOT NULL,
	"status" text DEFAULT 'active' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "users_handle_unique" UNIQUE("handle"),
	CONSTRAINT "users_webauthn_user_id_unique" UNIQUE("webauthn_user_id"),
	CONSTRAINT "users_status_check" CHECK ("users"."status" IN ('active', 'locked', 'deleted')),
	CONSTRAINT "users_webauthn_user_id_b64url_check" CHECK ("users"."webauthn_user_id" ~ '^[A-Za-z0-9_-]+$')
);
--> statement-breakpoint
CREATE TABLE "webauthn_challenges" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"challenge" text NOT NULL,
	"ceremony_type" text NOT NULL,
	"user_id" uuid,
	"recovery_code_id" uuid,
	"pending_handle" text,
	"pending_display_name" text,
	"webauthn_user_id" text,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "webauthn_challenges_challenge_unique" UNIQUE("challenge"),
	CONSTRAINT "webauthn_challenges_ceremony_type_check" CHECK ("webauthn_challenges"."ceremony_type" IN ('signup', 'login', 'add_credential', 'step_up', 'recovery_enroll')),
	CONSTRAINT "webauthn_challenges_b64url_check" CHECK ("webauthn_challenges"."challenge" ~ '^[A-Za-z0-9_-]+$')
);
--> statement-breakpoint
CREATE TABLE "webauthn_credentials" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"credential_id" text NOT NULL,
	"public_key" "bytea" NOT NULL,
	"sign_count" bigint DEFAULT 0 NOT NULL,
	"transports" text[] DEFAULT '{}' NOT NULL,
	"backup_eligible" boolean DEFAULT false NOT NULL,
	"backed_up" boolean DEFAULT false NOT NULL,
	"device_type" text NOT NULL,
	"authenticator_attachment" text,
	"aaguid" text,
	"friendly_name" text DEFAULT 'Passkey' NOT NULL,
	"last_used_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "webauthn_credentials_credential_id_unique" UNIQUE("credential_id"),
	CONSTRAINT "webauthn_credentials_b64url_check" CHECK ("webauthn_credentials"."credential_id" ~ '^[A-Za-z0-9_-]+$'),
	CONSTRAINT "webauthn_credentials_sign_count_check" CHECK ("webauthn_credentials"."sign_count" >= 0),
	CONSTRAINT "webauthn_credentials_device_type_check" CHECK ("webauthn_credentials"."device_type" IN ('singleDevice', 'multiDevice')),
	CONSTRAINT "webauthn_credentials_attachment_check" CHECK ("webauthn_credentials"."authenticator_attachment" IS NULL OR "webauthn_credentials"."authenticator_attachment" IN ('platform', 'cross-platform'))
);
--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_credential_id_webauthn_credentials_id_fk" FOREIGN KEY ("credential_id") REFERENCES "public"."webauthn_credentials"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_session_id_opaque_sessions_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."opaque_sessions"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "opaque_sessions" ADD CONSTRAINT "opaque_sessions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "opaque_sessions" ADD CONSTRAINT "opaque_sessions_credential_id_webauthn_credentials_id_fk" FOREIGN KEY ("credential_id") REFERENCES "public"."webauthn_credentials"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "recovery_codes" ADD CONSTRAINT "recovery_codes_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "webauthn_challenges" ADD CONSTRAINT "webauthn_challenges_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "webauthn_challenges" ADD CONSTRAINT "webauthn_challenges_recovery_code_id_recovery_codes_id_fk" FOREIGN KEY ("recovery_code_id") REFERENCES "public"."recovery_codes"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "webauthn_credentials" ADD CONSTRAINT "webauthn_credentials_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "audit_events_user_created_idx" ON "audit_events" USING btree ("user_id","created_at");--> statement-breakpoint
CREATE INDEX "audit_events_type_created_idx" ON "audit_events" USING btree ("event_type","created_at");--> statement-breakpoint
CREATE INDEX "audit_events_cleanup_idx" ON "audit_events" USING btree ("created_at");--> statement-breakpoint
CREATE INDEX "opaque_sessions_user_id_idx" ON "opaque_sessions" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "opaque_sessions_expires_idx" ON "opaque_sessions" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "opaque_sessions_abs_expires_idx" ON "opaque_sessions" USING btree ("absolute_expires_at");--> statement-breakpoint
CREATE INDEX "opaque_sessions_cleanup_idx" ON "opaque_sessions" USING btree ("revoked_at","expires_at");--> statement-breakpoint
CREATE INDEX "rate_limit_events_action_window_idx" ON "rate_limit_events" USING btree ("action","window_start");--> statement-breakpoint
CREATE INDEX "rate_limit_events_expires_idx" ON "rate_limit_events" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "rate_limit_events_cleanup_idx" ON "rate_limit_events" USING btree ("blocked_until","expires_at");--> statement-breakpoint
CREATE INDEX "recovery_codes_user_batch_idx" ON "recovery_codes" USING btree ("user_id","batch_version");--> statement-breakpoint
CREATE INDEX "recovery_codes_expires_idx" ON "recovery_codes" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "recovery_codes_cleanup_idx" ON "recovery_codes" USING btree ("used_at","revoked_at","expires_at");--> statement-breakpoint
CREATE INDEX "users_status_idx" ON "users" USING btree ("status");--> statement-breakpoint
CREATE INDEX "webauthn_challenges_user_ceremony_idx" ON "webauthn_challenges" USING btree ("user_id","ceremony_type");--> statement-breakpoint
CREATE INDEX "webauthn_challenges_expires_idx" ON "webauthn_challenges" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "webauthn_challenges_cleanup_idx" ON "webauthn_challenges" USING btree ("consumed_at","expires_at");--> statement-breakpoint
CREATE INDEX "webauthn_credentials_user_id_idx" ON "webauthn_credentials" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "webauthn_credentials_active_user_idx" ON "webauthn_credentials" USING btree ("user_id","revoked_at");--> statement-breakpoint
CREATE INDEX "webauthn_credentials_revoked_cleanup_idx" ON "webauthn_credentials" USING btree ("revoked_at");