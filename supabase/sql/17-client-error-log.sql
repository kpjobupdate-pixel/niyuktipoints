-- ---------------------------------------------------------------------------
-- 17. Client error log
--
-- The browser sends uncaught errors through log_client_error(). Rows are kept
-- for 30 days. Only admins can read them. Clients cannot insert, update or
-- delete rows directly.
-- Abuse limits: text is cut to 500 characters, and the table takes at most
-- 200 new rows per hour in total. Extra reports are dropped without an error,
-- so a broken page cannot flood the database.
-- STATUS: NOT APPLIED to the database and NOT tested yet.
-- Open issue: the DELETE at the top of log_client_error runs on every call,
-- including anonymous calls. Pruning should move out of this function
-- (manual or scheduled) before this file is applied.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.client_errors (
  id bigserial PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  user_id uuid,
  message text NOT NULL,
  source text,
  page text
);

CREATE INDEX IF NOT EXISTS client_errors_created_idx ON public.client_errors (created_at DESC);

ALTER TABLE public.client_errors ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.client_errors FROM anon, authenticated;
GRANT SELECT ON public.client_errors TO authenticated;
DROP POLICY IF EXISTS client_errors_admin_read ON public.client_errors;
CREATE POLICY client_errors_admin_read ON public.client_errors FOR SELECT TO authenticated USING (public.is_admin_user());

CREATE OR REPLACE FUNCTION public.log_client_error(p_message text, p_source text DEFAULT NULL, p_page text DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_recent bigint;
BEGIN
  DELETE FROM public.client_errors WHERE created_at < pg_catalog.now() - interval '30 days';

  IF p_message IS NULL OR pg_catalog.btrim(p_message) = '' THEN
    RETURN;
  END IF;

  SELECT count(*) INTO v_recent
  FROM public.client_errors
  WHERE created_at > pg_catalog.now() - interval '1 hour';
  IF v_recent >= 200 THEN
    RETURN;
  END IF;

  INSERT INTO public.client_errors (user_id, message, source, page)
  VALUES (
    auth.uid(),
    pg_catalog.left(p_message, 500),
    pg_catalog.left(p_source, 100),
    pg_catalog.left(p_page, 200)
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.log_client_error(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.log_client_error(text, text, text) TO anon, authenticated;
