-- ---------------------------------------------------------------------------
-- 17. Client error log
--
-- The browser sends uncaught errors through log_client_error(). That call only
-- inserts. It never deletes anything, because it can be called by anonymous
-- visitors. Only admins can read the table.
-- Old rows (30 days by default) are removed only by admin_prune_client_errors(),
-- which an administrator runs by hand. Nothing runs it automatically yet.
-- Abuse limits: text is cut to 500 characters, and the table takes at most
-- 200 new rows per hour in total. Extra reports are dropped without an error,
-- so a broken page cannot flood the database.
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

DO $policy$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'client_errors' AND policyname = 'client_errors_admin_read'
  ) THEN
    CREATE POLICY client_errors_admin_read ON public.client_errors
      FOR SELECT TO authenticated USING (public.is_admin_user());
  END IF;
END
$policy$;

CREATE OR REPLACE FUNCTION public.log_client_error(p_message text, p_source text DEFAULT NULL, p_page text DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_recent bigint;
BEGIN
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

-- Admin-only cleanup. Removes error reports older than p_days (default 30).
-- Non-admins get an error and nothing is deleted.
CREATE OR REPLACE FUNCTION public.admin_prune_client_errors(p_days integer DEFAULT 30)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_deleted bigint;
BEGIN
  IF NOT public.is_admin_user() THEN
    RAISE EXCEPTION 'Administrator access required' USING ERRCODE = '42501';
  END IF;

  DELETE FROM public.client_errors
  WHERE created_at < pg_catalog.now() - pg_catalog.make_interval(days => GREATEST(1, COALESCE(p_days, 30)));
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$function$;

REVOKE ALL ON FUNCTION public.admin_prune_client_errors(integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_prune_client_errors(integer) TO authenticated;
