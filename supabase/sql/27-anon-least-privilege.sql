-- ---------------------------------------------------------------------------
-- 27. Least privilege for signed-out visitors (anon).
--
-- RLS already hides private rows from anon, but anon still held INSERT, UPDATE,
-- DELETE, TRUNCATE, REFERENCES and TRIGGER on every public table, and SELECT on
-- private tables. Signed-out visitors never write to tables directly: contact
-- messages, error reports and campaign visits go through security definer
-- functions with their own limits. So anon loses everything except SELECT on the
-- public content tables it reads. Signed-in users keep their own grants.
-- ---------------------------------------------------------------------------

REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM anon;
REVOKE SELECT ON ALL TABLES IN SCHEMA public FROM anon;
GRANT SELECT ON public.site_settings, public.notices, public.resources, public.toppers,
  public.mock_tests, public.faq_items, public.departments, public.reviews, public.doubts TO anon;
