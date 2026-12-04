-- NiyuktiPoints: harden existing profile security helper functions
-- Run this entire script once in Supabase SQL Editor.
-- This preserves current function signatures and trigger behavior.
-- It only pins search_path to an empty path and schema-qualifies referenced objects.

CREATE OR REPLACE FUNCTION public.is_admin_user()
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles
    WHERE id = auth.uid()
      AND (
        is_admin = true
        OR pg_catalog.lower(pg_catalog.btrim(email)) = 'princeji9305@gmail.com'
      )
  );
$function$;

CREATE OR REPLACE FUNCTION public.is_not_banned()
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT NOT EXISTS (
    SELECT 1
    FROM public.profiles
    WHERE id = auth.uid()
      AND banned_until IS NOT NULL
      AND banned_until > pg_catalog.now()
  );
$function$;

CREATE OR REPLACE FUNCTION public.protect_sensitive_profile_fields()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF NOT public.is_admin_user() THEN
    NEW.is_admin := OLD.is_admin;
    NEW.banned_until := OLD.banned_until;
    NEW.ban_reason := OLD.ban_reason;
    NEW.coins := OLD.coins;
    NEW.streak := OLD.streak;
  END IF;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION public.protect_profile_fields()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF NOT public.is_admin_user() THEN
    NEW.is_admin := OLD.is_admin;
    NEW.email := OLD.email;
    NEW.badges := OLD.badges;
    NEW.pending_achievement := OLD.pending_achievement;
    NEW.banned_until := OLD.banned_until;
    NEW.ban_reason := OLD.ban_reason;

    IF NEW.coins > OLD.coins + 25 THEN
      NEW.coins := OLD.coins;
    END IF;

    IF NEW.study_seconds > OLD.study_seconds + 120 THEN
      NEW.study_seconds := OLD.study_seconds + 60;
    END IF;

    IF NEW.study_seconds < OLD.study_seconds THEN
      NEW.study_seconds := OLD.study_seconds;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

-- Verification: all four functions should report search_path={}.
SELECT
  p.proname AS function_name,
  p.prosecdef AS security_definer,
  p.proconfig AS function_settings
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND p.proname IN (
    'is_admin_user',
    'is_not_banned',
    'protect_sensitive_profile_fields',
    'protect_profile_fields'
  )
ORDER BY p.proname;
