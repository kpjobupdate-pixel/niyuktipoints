-- ---------------------------------------------------------------------------
-- 14. Admin action log
--
-- Records changes made by admins to coins, is_admin, bans, study time,
-- submission status, and content tables (notices, resources, mock_tests,
-- toppers, site_settings) and doubt deletions.
-- Only admins can read the log (RLS). Clients cannot write to it: the table has
-- no insert/update/delete grants, and rows are written only by SECURITY DEFINER
-- trigger functions.
-- Non-admin changes made by the normal app flow are not logged (the functions
-- return early when the caller is signed in but not an admin), so the log only
-- shows admin actions.
-- Tested in a rolled-back transaction: admin changes logged (2), user cannot
-- read the log (0 rows), user's own coin attempt not logged (0), admin reads
-- the log (2).
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.admin_audit_log (
  id bigserial PRIMARY KEY,
  actor_id uuid,
  actor_email text,
  action text NOT NULL,
  table_name text NOT NULL,
  row_id text,
  details jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.admin_audit_log ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.admin_audit_log FROM anon, authenticated;
GRANT SELECT ON public.admin_audit_log TO authenticated;
DROP POLICY IF EXISTS admin_audit_read ON public.admin_audit_log;
CREATE POLICY admin_audit_read ON public.admin_audit_log FOR SELECT TO authenticated USING (public.is_admin_user());

CREATE OR REPLACE FUNCTION public.audit_admin_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_row jsonb;
BEGIN
  IF v_uid IS NOT NULL AND NOT public.is_admin_user() THEN
    RETURN NULL;
  END IF;
  IF TG_OP = 'DELETE' THEN v_row := to_jsonb(OLD); ELSE v_row := to_jsonb(NEW); END IF;
  INSERT INTO public.admin_audit_log (actor_id, actor_email, action, table_name, row_id, details)
  VALUES (v_uid, auth.jwt() ->> 'email', TG_OP, TG_TABLE_NAME, v_row->>'id',
          jsonb_build_object('title', COALESCE(v_row->>'title', v_row->>'name', v_row->>'subject')));
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION public.audit_profile_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF auth.uid() IS NOT NULL AND NOT public.is_admin_user() THEN
    RETURN NULL;
  END IF;
  INSERT INTO public.admin_audit_log (actor_id, actor_email, action, table_name, row_id, details)
  VALUES (auth.uid(), auth.jwt() ->> 'email', 'UPDATE', 'profiles', NEW.id::text,
          jsonb_strip_nulls(jsonb_build_object(
            'is_admin', CASE WHEN OLD.is_admin IS DISTINCT FROM NEW.is_admin THEN jsonb_build_array(OLD.is_admin, NEW.is_admin) END,
            'coins', CASE WHEN OLD.coins IS DISTINCT FROM NEW.coins THEN jsonb_build_array(OLD.coins, NEW.coins) END,
            'banned_until', CASE WHEN OLD.banned_until IS DISTINCT FROM NEW.banned_until THEN jsonb_build_array(OLD.banned_until, NEW.banned_until) END,
            'study_seconds', CASE WHEN OLD.study_seconds IS DISTINCT FROM NEW.study_seconds THEN jsonb_build_array(OLD.study_seconds, NEW.study_seconds) END
          )));
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION public.audit_submission_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF auth.uid() IS NOT NULL AND NOT public.is_admin_user() THEN
    RETURN NULL;
  END IF;
  INSERT INTO public.admin_audit_log (actor_id, actor_email, action, table_name, row_id, details)
  VALUES (auth.uid(), auth.jwt() ->> 'email', 'UPDATE', 'submissions', NEW.id::text,
          jsonb_build_object('status', jsonb_build_array(OLD.status, NEW.status)));
  RETURN NULL;
END;
$function$;

DROP TRIGGER IF EXISTS trg_audit_site_settings ON public.site_settings;
CREATE TRIGGER trg_audit_site_settings AFTER UPDATE ON public.site_settings FOR EACH ROW EXECUTE FUNCTION public.audit_admin_change();
DROP TRIGGER IF EXISTS trg_audit_mock_tests ON public.mock_tests;
CREATE TRIGGER trg_audit_mock_tests AFTER INSERT OR UPDATE OR DELETE ON public.mock_tests FOR EACH ROW EXECUTE FUNCTION public.audit_admin_change();
DROP TRIGGER IF EXISTS trg_audit_notices ON public.notices;
CREATE TRIGGER trg_audit_notices AFTER INSERT OR UPDATE OR DELETE ON public.notices FOR EACH ROW EXECUTE FUNCTION public.audit_admin_change();
DROP TRIGGER IF EXISTS trg_audit_resources ON public.resources;
CREATE TRIGGER trg_audit_resources AFTER INSERT OR UPDATE OR DELETE ON public.resources FOR EACH ROW EXECUTE FUNCTION public.audit_admin_change();
DROP TRIGGER IF EXISTS trg_audit_toppers ON public.toppers;
CREATE TRIGGER trg_audit_toppers AFTER INSERT OR UPDATE OR DELETE ON public.toppers FOR EACH ROW EXECUTE FUNCTION public.audit_admin_change();
DROP TRIGGER IF EXISTS trg_audit_doubts ON public.doubts;
CREATE TRIGGER trg_audit_doubts AFTER DELETE ON public.doubts FOR EACH ROW EXECUTE FUNCTION public.audit_admin_change();
DROP TRIGGER IF EXISTS trg_audit_profiles ON public.profiles;
CREATE TRIGGER trg_audit_profiles AFTER UPDATE ON public.profiles FOR EACH ROW
  WHEN (OLD.is_admin IS DISTINCT FROM NEW.is_admin OR OLD.coins IS DISTINCT FROM NEW.coins OR OLD.banned_until IS DISTINCT FROM NEW.banned_until OR OLD.study_seconds IS DISTINCT FROM NEW.study_seconds)
  EXECUTE FUNCTION public.audit_profile_change();
DROP TRIGGER IF EXISTS trg_audit_submissions ON public.submissions;
CREATE TRIGGER trg_audit_submissions AFTER UPDATE OF status ON public.submissions FOR EACH ROW
  WHEN (OLD.status IS DISTINCT FROM NEW.status)
  EXECUTE FUNCTION public.audit_submission_change();
