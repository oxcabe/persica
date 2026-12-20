-- Run as the migration owner in a dedicated Persica database.
-- Set the psql variable runtime_role to the login used by persica serve.
BEGIN;
GRANT USAGE ON SCHEMA public TO :"runtime_role";
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"runtime_role";
REVOKE INSERT, UPDATE, DELETE ON public.instance, public._sqlx_migrations FROM :"runtime_role";
GRANT UPDATE (key_revision, client_revision, max_signing_lifetime_ms)
  ON public.instance TO :"runtime_role";
REVOKE UPDATE, DELETE ON public.audit_event FROM :"runtime_role";
REVOKE DELETE ON public.signing_key FROM :"runtime_role";
COMMIT;
