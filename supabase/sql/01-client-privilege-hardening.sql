-- NiyuktiPoints Security Hardening (Phase 1)
-- Safe privilege reduction only. Does not alter rows, RLS policies, triggers, functions, or app-facing CRUD grants.
-- Run once in Supabase SQL Editor. This removes non-runtime schema privileges
-- (TRUNCATE, TRIGGER, REFERENCES) from client roles on audited tables.
-- RLS remains responsible for row-level access.

BEGIN;

REVOKE TRUNCATE, TRIGGER, REFERENCES ON TABLE
  public.profiles,
  public.submissions,
  public.doubts,
  public.site_settings,
  public.mock_tests,
  public.reviews,
  public.notices,
  public.resources,
  public.toppers
FROM anon, authenticated;

COMMIT;

-- Verification: these three privileges should now be false for both client roles.
SELECT
  table_name,
  has_table_privilege('anon', format('public.%I', table_name), 'TRUNCATE') AS anon_can_truncate,
  has_table_privilege('authenticated', format('public.%I', table_name), 'TRUNCATE') AS authenticated_can_truncate,
  has_table_privilege('anon', format('public.%I', table_name), 'TRIGGER') AS anon_can_create_trigger,
  has_table_privilege('authenticated', format('public.%I', table_name), 'TRIGGER') AS authenticated_can_create_trigger,
  has_table_privilege('anon', format('public.%I', table_name), 'REFERENCES') AS anon_can_add_references,
  has_table_privilege('authenticated', format('public.%I', table_name), 'REFERENCES') AS authenticated_can_add_references
FROM (VALUES
  ('profiles'), ('submissions'), ('doubts'), ('site_settings'),
  ('mock_tests'), ('reviews'), ('notices'), ('resources'), ('toppers')
) AS t(table_name)
ORDER BY table_name;
