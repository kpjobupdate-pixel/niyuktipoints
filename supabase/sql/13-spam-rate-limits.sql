-- ---------------------------------------------------------------------------
-- 13. Spam limits for doubts, answers and submissions (non-admins only)
--
-- Questions: 5 per hour. Answers: 20 per hour. Submissions: 5 per 24 hours.
-- Admins are not limited. The triggers are named trg_z_* so they run after the
-- field-protection triggers (trg_protect_*), which fix entry_type first.
-- Tested in a rolled-back transaction: 5 ok, 6th blocked; admin 6 ok.
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.enforce_doubt_rate_limit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_count bigint;
  v_max integer := 5;
BEGIN
  IF NEW.user_id IS NULL OR public.is_admin_user() THEN
    RETURN NEW;
  END IF;
  IF NEW.entry_type = 'answer' THEN v_max := 20; END IF;
  SELECT count(*) INTO v_count FROM public.doubts d
  WHERE d.user_id = NEW.user_id
    AND d.entry_type = NEW.entry_type
    AND d.created_at > pg_catalog.now() - interval '1 hour';
  IF v_count >= v_max THEN
    RAISE EXCEPTION 'Too many posts in a short time. Please try again later.' USING ERRCODE = '53400';
  END IF;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION public.enforce_submission_rate_limit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_count bigint;
BEGIN
  IF NEW.user_id IS NULL OR public.is_admin_user() THEN
    RETURN NEW;
  END IF;
  SELECT count(*) INTO v_count FROM public.submissions s
  WHERE s.user_id = NEW.user_id
    AND s.created_at > pg_catalog.now() - interval '24 hours';
  IF v_count >= 5 THEN
    RAISE EXCEPTION 'Daily submission limit reached. Please try again tomorrow.' USING ERRCODE = '53400';
  END IF;
  RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS trg_z_doubt_rate_limit ON public.doubts;
CREATE TRIGGER trg_z_doubt_rate_limit BEFORE INSERT ON public.doubts FOR EACH ROW EXECUTE FUNCTION public.enforce_doubt_rate_limit();
DROP TRIGGER IF EXISTS trg_z_submission_rate_limit ON public.submissions;
CREATE TRIGGER trg_z_submission_rate_limit BEFORE INSERT ON public.submissions FOR EACH ROW EXECUTE FUNCTION public.enforce_submission_rate_limit();
