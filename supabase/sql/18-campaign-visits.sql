-- ---------------------------------------------------------------------------
-- 18. Campaign visits (UTM tracking)
--
-- When someone opens the site from a link with utm_source / utm_medium /
-- utm_campaign, the browser sends those three values once per session through
-- log_campaign_visit(). The row also stores the user_id when the visitor is signed in.
-- Only admins can read the table. Clients cannot insert, update or delete rows.
-- Abuse limit: at most 5000 new rows per hour in total. Extra reports are
-- dropped without an error. Values are cut to fixed lengths and lower-cased
-- source and medium.
-- Nothing is deleted automatically. Admins clear old rows by hand if needed.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.campaign_visits (
  id bigserial PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  utm_source text NOT NULL,
  utm_medium text,
  utm_campaign text,
  user_id uuid
);

CREATE INDEX IF NOT EXISTS campaign_visits_created_idx ON public.campaign_visits (created_at DESC);

ALTER TABLE public.campaign_visits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.campaign_visits FROM anon, authenticated;
GRANT SELECT ON public.campaign_visits TO authenticated;

DO $policy$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'campaign_visits' AND policyname = 'campaign_visits_admin_read'
  ) THEN
    CREATE POLICY campaign_visits_admin_read ON public.campaign_visits
      FOR SELECT TO authenticated USING (public.is_admin_user());
  END IF;
END
$policy$;

CREATE OR REPLACE FUNCTION public.log_campaign_visit(p_source text, p_medium text DEFAULT NULL, p_campaign text DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_recent bigint;
BEGIN
  IF p_source IS NULL OR pg_catalog.btrim(p_source) = '' THEN
    RETURN;
  END IF;

  SELECT count(*) INTO v_recent
  FROM public.campaign_visits
  WHERE created_at > pg_catalog.now() - interval '1 hour';
  IF v_recent >= 5000 THEN
    RETURN;
  END IF;

  INSERT INTO public.campaign_visits (utm_source, utm_medium, utm_campaign, user_id)
  VALUES (
    pg_catalog.left(pg_catalog.lower(pg_catalog.btrim(p_source)), 60),
    pg_catalog.left(pg_catalog.lower(pg_catalog.btrim(p_medium)), 60),
    pg_catalog.left(pg_catalog.btrim(p_campaign), 100),
    auth.uid()
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.log_campaign_visit(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.log_campaign_visit(text, text, text) TO anon, authenticated;
