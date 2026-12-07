-- ---------------------------------------------------------------------------
-- 16. Notifications for doubt answers and verified solutions
--
-- Two kinds of notification, both written only by triggers:
--   doubt_answered   -> the asker, when someone else answers their question
--   answer_verified  -> the answer author, when the asker marks it as the solution
-- Nobody answering their own question gets a notification.
-- Clients can read only their own rows. They cannot insert, update or delete.
-- Marking as read goes through mark_notifications_read(), which only changes
-- the caller's own unread rows.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.notifications (
  id bigserial PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('doubt_answered', 'answer_verified')),
  title text NOT NULL,
  body text NOT NULL DEFAULT '',
  related_id uuid,
  read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS notifications_user_created_idx ON public.notifications (user_id, created_at DESC);

ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.notifications FROM anon, authenticated;
GRANT SELECT ON public.notifications TO authenticated;
DROP POLICY IF EXISTS notifications_select_own ON public.notifications;
CREATE POLICY notifications_select_own ON public.notifications FOR SELECT TO authenticated USING (user_id = auth.uid());

CREATE OR REPLACE FUNCTION public.notify_doubt_answer()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_owner uuid;
  v_subject text;
BEGIN
  IF NEW.entry_type IS DISTINCT FROM 'answer' OR NEW.reply_to_id IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT d.user_id, d.subject INTO v_owner, v_subject
  FROM public.doubts d
  WHERE d.id = NEW.reply_to_id AND d.entry_type = 'doubt';
  IF v_owner IS NULL OR v_owner = NEW.user_id THEN
    RETURN NULL;
  END IF;
  INSERT INTO public.notifications (user_id, kind, title, body, related_id)
  VALUES (
    v_owner,
    'doubt_answered',
    'Someone answered your doubt',
    pg_catalog.left(COALESCE(v_subject, '') || ': ' || COALESCE(NEW.answer, ''), 160),
    NEW.reply_to_id
  );
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION public.notify_answer_verified()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF NEW.entry_type = 'answer'
     AND NEW.is_verified_solution IS TRUE
     AND OLD.is_verified_solution IS DISTINCT FROM NEW.is_verified_solution
     AND NEW.user_id IS NOT NULL THEN
    INSERT INTO public.notifications (user_id, kind, title, body, related_id)
    VALUES (
      NEW.user_id,
      'answer_verified',
      'Your answer was marked as the solution',
      'The student who asked the doubt marked your answer as the verified solution.',
      NEW.reply_to_id
    );
  END IF;
  RETURN NULL;
END;
$function$;

DROP TRIGGER IF EXISTS trg_notify_doubt_answer ON public.doubts;
CREATE TRIGGER trg_notify_doubt_answer AFTER INSERT ON public.doubts
  FOR EACH ROW EXECUTE FUNCTION public.notify_doubt_answer();

DROP TRIGGER IF EXISTS trg_notify_answer_verified ON public.doubts;
CREATE TRIGGER trg_notify_answer_verified AFTER UPDATE OF is_verified_solution ON public.doubts
  FOR EACH ROW EXECUTE FUNCTION public.notify_answer_verified();

CREATE OR REPLACE FUNCTION public.mark_notifications_read()
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_n integer;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Sign in required' USING ERRCODE = '42501';
  END IF;
  UPDATE public.notifications
  SET read_at = pg_catalog.now()
  WHERE user_id = auth.uid() AND read_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$function$;

REVOKE ALL ON FUNCTION public.mark_notifications_read() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.mark_notifications_read() TO authenticated;
