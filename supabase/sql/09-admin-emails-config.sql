-- ---------------------------------------------------------------------------
-- 09. Admin emails in one table instead of hardcoded in SQL
--
-- Before: the admin email 'princeji9305@gmail.com' was hardcoded in
--   is_admin_user() (03/04), protect_profile_insert_fields() (05),
--   handle_new_user() (auth.users trigger) and three storage policies (01).
-- After: public.admin_emails is the single source of truth for the DB side.
--   The table has RLS on and no policies, and anon/authenticated have no
--   privileges, so clients cannot read or change it.
--   Earlier files 01, 03, 04 and 05 are history; this file supersedes their
--   email checks. Frontend ADMIN_EMAIL in index.html is a display shortcut only;
--   the database enforces admin rights.
--
-- To add an admin later, insert the lowercased email as the owner (SQL editor).
-- To remove one, delete the row. Existing profiles.is_admin = true still counts.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.admin_emails (
  email text PRIMARY KEY CHECK (email = pg_catalog.lower(pg_catalog.btrim(email))),
  note text,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.admin_emails ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.admin_emails FROM anon, authenticated;
INSERT INTO public.admin_emails (email, note) VALUES ('princeji9305@gmail.com', 'Chief administrator') ON CONFLICT (email) DO NOTHING;

CREATE OR REPLACE FUNCTION public.is_admin_user()
 RETURNS boolean
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles WHERE id = auth.uid() AND is_admin = true
  )
  OR EXISTS (
    SELECT 1 FROM public.admin_emails ae
    WHERE ae.email = pg_catalog.lower(pg_catalog.btrim(COALESCE(auth.jwt() ->> 'email', '')))
  );
$function$;

CREATE OR REPLACE FUNCTION public.handle_new_user()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_is_admin boolean := false;
  v_name text;
BEGIN
  SELECT EXISTS (SELECT 1 FROM public.admin_emails ae WHERE ae.email = LOWER(TRIM(NEW.email)))
    INTO v_is_admin;

  v_name := COALESCE(
    NEW.raw_user_meta_data->>'full_name',
    NEW.raw_user_meta_data->>'name',
    split_part(NEW.email, '@', 1)
  );

  INSERT INTO public.profiles (id, email, full_name, coins, streak, last_login_date, study_seconds, is_admin)
  VALUES (NEW.id, LOWER(TRIM(NEW.email)), v_name, 50, 1, CURRENT_DATE, 0, v_is_admin)
  ON CONFLICT (id) DO UPDATE
  SET email = EXCLUDED.email,
      is_admin = public.profiles.is_admin OR EXCLUDED.is_admin;

  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION public.protect_profile_insert_fields()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
DECLARE jwt_email text;
BEGIN
  IF auth.uid() IS NOT NULL THEN
    IF NEW.id IS DISTINCT FROM auth.uid() THEN
      RAISE EXCEPTION 'A user may only create their own profile' USING ERRCODE = '42501';
    END IF;
    jwt_email := pg_catalog.lower(pg_catalog.btrim(COALESCE(auth.jwt() ->> 'email', '')));
    NEW.is_admin := EXISTS (SELECT 1 FROM public.admin_emails ae WHERE ae.email = jwt_email);
    NEW.coins := 50;
    NEW.streak := 1;
    NEW.last_login_date := CURRENT_DATE;
    NEW.study_seconds := 0;
    IF jwt_email <> '' THEN NEW.email := jwt_email; END IF;
  END IF;
  RETURN NEW;
END;
$function$;

ALTER POLICY "Admin can upload study materials" ON storage.objects
  WITH CHECK (bucket_id = 'study-materials'::text AND public.is_admin_user());
ALTER POLICY "Admin can update study materials" ON storage.objects
  USING (bucket_id = 'study-materials'::text AND public.is_admin_user())
  WITH CHECK (bucket_id = 'study-materials'::text AND public.is_admin_user());
ALTER POLICY "Admin can delete study materials" ON storage.objects
  USING (bucket_id = 'study-materials'::text AND public.is_admin_user());
