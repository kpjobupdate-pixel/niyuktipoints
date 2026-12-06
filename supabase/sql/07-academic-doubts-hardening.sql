-- ---------------------------------------------------------------------------
-- 07. Academic doubts: fix posting and close the insert bypass
--
-- Problem 1 (bug): the app inserts only user_id, user_name, entry_type,
--   subject and question. student_name, branch_sem and question_image_url are
--   NOT NULL with no default, so every post failed with a not-null error.
-- Problem 2 (security): policy "Auth users insert doubts" allowed any signed-in
--   user to insert a row for another user_id with is_verified_solution = true,
--   and it also skipped the ban check.
--
-- Fix:
-- - "Auth users insert doubts" is neutralised with WITH CHECK (false). The
--   remaining policy doubts_insert_auth (own user_id, not banned) is the only
--   insert path. A plain DROP POLICY is still to be done as tidy-up.
-- - anon loses INSERT/UPDATE/DELETE on doubts (SELECT stays for the public feed).
-- - Trigger protect_doubt_fields fills blank student_name, branch_sem and
--   question_image_url, and forces is_verified_solution = false and
--   entry_type = 'doubt' for non-admin inserts. Non-admin updates cannot change
--   the verified flag, entry_type or user_id.
-- ---------------------------------------------------------------------------

ALTER POLICY "Auth users insert doubts" ON public.doubts WITH CHECK (false);
REVOKE INSERT, UPDATE, DELETE ON public.doubts FROM anon;

CREATE OR REPLACE FUNCTION public.protect_doubt_fields()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_name text;
  v_branch text;
BEGIN
  SELECT NULLIF(btrim(p.full_name), ''), NULLIF(btrim(p.branch), '')
    INTO v_name, v_branch
  FROM public.profiles p
  WHERE p.id = NEW.user_id;

  NEW.user_name := COALESCE(NULLIF(btrim(NEW.user_name), ''), v_name, 'Student');
  NEW.student_name := COALESCE(NULLIF(btrim(NEW.student_name), ''), NEW.user_name);
  NEW.branch_sem := COALESCE(NULLIF(btrim(NEW.branch_sem), ''), v_branch, 'Diploma');
  NEW.question_image_url := COALESCE(NEW.question_image_url, '');

  IF NOT public.is_admin_user() THEN
    IF TG_OP = 'INSERT' THEN
      NEW.is_verified_solution := false;
      NEW.entry_type := 'doubt';
    ELSE
      NEW.is_verified_solution := OLD.is_verified_solution;
      NEW.entry_type := OLD.entry_type;
      NEW.user_id := OLD.user_id;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS trg_protect_doubt_fields ON public.doubts;
CREATE TRIGGER trg_protect_doubt_fields
BEFORE INSERT OR UPDATE ON public.doubts
FOR EACH ROW EXECUTE FUNCTION public.protect_doubt_fields();
