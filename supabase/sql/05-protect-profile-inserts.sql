-- NiyuktiPoints: protect profile creation (INSERT)
-- Run once in Supabase SQL Editor after reviewing the verification output.
-- Authenticated users may create only their own profile (existing RLS policy).
-- This trigger prevents clients from choosing admin status or initial rewards.
-- Trusted service-role operations (auth.uid() IS NULL) are left unchanged.

CREATE OR REPLACE FUNCTION public.protect_profile_insert_fields()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  jwt_email text;
BEGIN
  -- Apply client-side protections only to requests with an authenticated user.
  IF auth.uid() IS NOT NULL THEN
    IF NEW.id IS DISTINCT FROM auth.uid() THEN
      RAISE EXCEPTION 'A user may only create their own profile'
        USING ERRCODE = '42501';
    END IF;

    jwt_email := pg_catalog.lower(
      pg_catalog.btrim(COALESCE(auth.jwt() ->> 'email', ''))
    );

    -- Never trust is_admin supplied by the browser.
    -- Grant initial admin status only to the configured, authenticated account.
    NEW.is_admin := (jwt_email = 'princeji9305@gmail.com');

    -- Initial balances and counters are server-controlled.
    NEW.coins := 50;
    NEW.streak := 1;
    NEW.last_login_date := pg_catalog.current_date;
    NEW.study_seconds := 0;

    -- Use the email claim from the verified auth token, not browser input.
    IF jwt_email <> '' THEN
      NEW.email := jwt_email;
    END IF;
  END IF;

  RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS trg_protect_profile_insert_fields ON public.profiles;

CREATE TRIGGER trg_protect_profile_insert_fields
BEFORE INSERT ON public.profiles
FOR EACH ROW
EXECUTE FUNCTION public.protect_profile_insert_fields();

-- Verification: exactly one enabled BEFORE INSERT trigger should be returned.
SELECT
  t.tgname AS trigger_name,
  t.tgenabled AS enabled_state,
  pg_catalog.pg_get_triggerdef(t.oid, true) AS trigger_definition,
  p.prosecdef AS function_is_security_definer,
  p.proconfig AS function_settings
FROM pg_catalog.pg_trigger t
JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
WHERE n.nspname = 'public'
  AND c.relname = 'profiles'
  AND t.tgname = 'trg_protect_profile_insert_fields'
  AND NOT t.tgisinternal;
