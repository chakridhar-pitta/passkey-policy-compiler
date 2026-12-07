CREATE TABLE IF NOT EXISTS "compiler_user_roles" (
	"user_id" uuid PRIMARY KEY NOT NULL REFERENCES "public"."users"("id") ON DELETE CASCADE ON UPDATE NO ACTION,
	"role" text DEFAULT 'user' NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "compiler_user_roles_role_check" CHECK ("role" IN ('user', 'admin'))
);
