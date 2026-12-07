-- ---------------------------------------------------------------------------
-- 20. Contact form messages (replaces the public owner email on the site)
--
-- Visitors send messages through submit_contact_message(). Nobody except the
-- admin can read, mark or delete them. Visitors never see other messages.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.contact_messages (
  id bigserial PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  email text NOT NULL CHECK (char_length(email) BETWEEN 5 AND 200 AND email LIKE '%_@_%'),
  message text NOT NULL CHECK (char_length(message) BETWEEN 10 AND 2000),
  is_read boolean NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS contact_messages_created_idx ON public.contact_messages (created_at DESC);

ALTER TABLE public.contact_messages ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.contact_messages FROM PUBLIC, anon, authenticated;
GRANT SELECT, UPDATE, DELETE ON public.contact_messages TO authenticated;

DO $policy$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'contact_messages' AND policyname = 'contact_messages_admin_select') THEN
    CREATE POLICY contact_messages_admin_select ON public.contact_messages FOR SELECT TO authenticated USING (public.is_admin_user());
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'contact_messages' AND policyname = 'contact_messages_admin_update') THEN
    CREATE POLICY contact_messages_admin_update ON public.contact_messages FOR UPDATE TO authenticated USING (public.is_admin_user()) WITH CHECK (public.is_admin_user());
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'contact_messages' AND policyname = 'contact_messages_admin_delete') THEN
    CREATE POLICY contact_messages_admin_delete ON public.contact_messages FOR DELETE TO authenticated USING (public.is_admin_user());
  END IF;
END
$policy$;

CREATE OR REPLACE FUNCTION public.submit_contact_message(p_name text, p_email text, p_message text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_recent bigint;
  v_name text := pg_catalog.btrim(COALESCE(p_name, ''));
  v_email text := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_email, '')));
  v_message text := pg_catalog.btrim(COALESCE(p_message, ''));
BEGIN
  -- Global cap so a bot cannot flood the inbox. Normal traffic stays far below it.
  SELECT count(*) INTO v_recent
  FROM public.contact_messages
  WHERE created_at > pg_catalog.now() - interval '1 hour';
  IF v_recent >= 100 THEN
    RAISE EXCEPTION 'Too many messages right now. Please try again later.';
  END IF;

  IF char_length(v_name) < 1 OR char_length(v_name) > 80 THEN
    RAISE EXCEPTION 'Name must be 1 to 80 characters.';
  END IF;
  IF char_length(v_email) < 5 OR char_length(v_email) > 200 OR v_email NOT LIKE '%_@_%' THEN
    RAISE EXCEPTION 'Enter a valid email address.';
  END IF;
  IF char_length(v_message) < 10 OR char_length(v_message) > 2000 THEN
    RAISE EXCEPTION 'Message must be 10 to 2000 characters.';
  END IF;

  INSERT INTO public.contact_messages (name, email, message)
  VALUES (v_name, v_email, v_message);
END;
$function$;

REVOKE ALL ON FUNCTION public.submit_contact_message(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.submit_contact_message(text, text, text) TO anon, authenticated;
