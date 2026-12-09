-- ---------------------------------------------------------------------------
-- 24. Rejection reasons for student submissions, and owner edits for departments.
--
-- 1. submissions.reject_reason: an administrator gives a short reason when a
--    submission is rejected. A trigger writes a notification for the student
--    with that reason. Notifications are still written only by triggers.
-- 2. departments: the site owner can edit the home page department cards, as
--    administrators already can. Public visitors still see only active rows.
-- ---------------------------------------------------------------------------

ALTER TABLE public.submissions ADD COLUMN IF NOT EXISTS reject_reason text;
ALTER TABLE public.submissions DROP CONSTRAINT IF EXISTS submissions_reject_reason_length;
ALTER TABLE public.submissions ADD CONSTRAINT submissions_reject_reason_length
  CHECK (reject_reason IS NULL OR char_length(reject_reason) <= 500);

ALTER TABLE public.notifications DROP CONSTRAINT IF EXISTS notifications_kind_check;
ALTER TABLE public.notifications ADD CONSTRAINT notifications_kind_check
  CHECK (kind IN ('doubt_answered', 'answer_verified', 'submission_rejected'));

CREATE OR REPLACE FUNCTION public.notify_submission_rejected()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF NEW.status = 'rejected'
     AND OLD.status IS DISTINCT FROM 'rejected'
     AND NEW.user_id IS NOT NULL THEN
    INSERT INTO public.notifications (user_id, kind, title, body, related_id)
    VALUES (
      NEW.user_id,
      'submission_rejected',
      'Your submission was not approved',
      pg_catalog.left(
        COALESCE(NULLIF(pg_catalog.btrim(NEW.title), ''), 'Submission') || ': ' ||
        COALESCE(NULLIF(pg_catalog.btrim(NEW.reject_reason), ''), 'No reason was given.'),
        500
      ),
      NULL
    );
  END IF;
  RETURN NULL;
END;
$function$;
REVOKE ALL ON FUNCTION public.notify_submission_rejected() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_notify_submission_rejected ON public.submissions;
CREATE TRIGGER trg_notify_submission_rejected AFTER UPDATE OF status ON public.submissions
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status)
  EXECUTE FUNCTION public.notify_submission_rejected();

DROP POLICY IF EXISTS departments_select ON public.departments;
CREATE POLICY departments_select ON public.departments
  FOR SELECT USING (is_active OR public.is_admin_user() OR public.is_site_owner());

DROP POLICY IF EXISTS departments_admin_write ON public.departments;
CREATE POLICY departments_admin_write ON public.departments
  FOR ALL USING (public.is_admin_user() OR public.is_site_owner())
  WITH CHECK (public.is_admin_user() OR public.is_site_owner());
