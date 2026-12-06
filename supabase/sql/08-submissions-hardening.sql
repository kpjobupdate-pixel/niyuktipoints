-- ---------------------------------------------------------------------------
-- 08. Submissions: fix inserts and close the anonymous and spoofing paths
--
-- Problem 1 (bug): the resource form and the badge-claim form insert only
--   user_id, user_email, submission_type, title, url/notes and status.
--   student_name, phone, email, branch_sem and details are NOT NULL with no
--   default, so both forms failed with a not-null error.
-- Problem 2 (security): "Anyone can submit forms" (anon, WITH CHECK true) and
--   "Auth users insert submissions" (any signed-in user, no ownership or ban
--   check) let callers insert rows for any user_id and with any status.
--
-- Fix:
-- - Both loose insert policies are neutralised with WITH CHECK (false).
--   submissions_insert_auth (own user_id, not banned) is the only insert path.
--   A plain DROP POLICY is still to be done as tidy-up.
-- - Trigger protect_submission_fields fills blank student_name, email, phone,
--   branch_sem and details. Non-admin inserts are forced to status = 'pending'.
--   Non-admin updates cannot change status or user_id.
-- ---------------------------------------------------------------------------

ALTER POLICY "Anyone can submit forms" ON public.submissions WITH CHECK (false);
ALTER POLICY "Auth users insert submissions" ON public.submissions WITH CHECK (false);

CREATE OR REPLACE FUNCTION public.protect_submission_fields()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_name text;
  v_branch text;
  v_email text;
BEGIN
  SELECT NULLIF(btrim(p.full_name), ''), NULLIF(btrim(p.branch), ''), NULLIF(btrim(p.email), '')
    INTO v_name, v_branch, v_email
  FROM public.profiles p
  WHERE p.id = NEW.user_id;

  NEW.student_name := COALESCE(NULLIF(btrim(NEW.student_name), ''), v_name, NULLIF(btrim(NEW.user_email), ''), 'Student');
  NEW.email := COALESCE(NULLIF(btrim(NEW.email), ''), NULLIF(btrim(NEW.user_email), ''), v_email, '');
  NEW.phone := COALESCE(NEW.phone, '');
  NEW.branch_sem := COALESCE(NULLIF(btrim(NEW.branch_sem), ''), v_branch, 'Diploma');
  NEW.details := COALESCE(NULLIF(btrim(NEW.details), ''), NULLIF(btrim(NEW.notes), ''), NULLIF(btrim(NEW.title), ''), '');

  IF NOT public.is_admin_user() THEN
    IF TG_OP = 'INSERT' THEN
      NEW.status := 'pending';
    ELSE
      NEW.status := OLD.status;
      NEW.user_id := OLD.user_id;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS trg_protect_submission_fields ON public.submissions;
CREATE TRIGGER trg_protect_submission_fields
BEFORE INSERT OR UPDATE ON public.submissions
FOR EACH ROW EXECUTE FUNCTION public.protect_submission_fields();
