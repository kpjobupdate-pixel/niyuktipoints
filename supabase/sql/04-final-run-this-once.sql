-- NiyuktiPoints: FINAL CURRENT STEP (function hardening + read-only audit)
-- Run this COMPLETE file once in Supabase SQL Editor.
-- Part A safely pins the four existing helper functions to an empty search_path.
-- Part B returns a read-only security audit. It does not change policies, grants,
-- triggers, rows, rewards, or application data.
-- IMPORTANT: Part A preserves current trigger behavior; reward-flow changes are
-- deliberately NOT guessed here because they require the live schema/audit output.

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



-- Part A verification: all four functions should show search_path={}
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

-- Part B: read-only profile/reward security audit

-- Run this entire file once in Supabase SQL Editor.
-- It returns one result set: one row per section, with JSON data.
-- No tables, policies, triggers, functions, privileges, or user data are changed.

WITH
profile_columns AS (
  SELECT jsonb_agg(to_jsonb(x) ORDER BY x.ordinal_position) AS data
  FROM (
    SELECT ordinal_position, column_name, data_type, column_default, is_nullable
    FROM information_schema.columns
    WHERE table_schema='public' AND table_name='profiles'
      AND column_name IN ('id','coins','streak','last_login_date','study_seconds','is_admin')
  ) x
),
profile_policies AS (
  SELECT jsonb_agg(to_jsonb(x) ORDER BY x.cmd, x.policyname) AS data
  FROM (
    SELECT policyname, permissive, roles, cmd, qual AS using_expression,
           with_check AS check_expression
    FROM pg_policies
    WHERE schemaname='public' AND tablename='profiles'
  ) x
),
profile_triggers AS (
  SELECT jsonb_agg(to_jsonb(x) ORDER BY x.trigger_name) AS data
  FROM (
    SELECT t.tgname AS trigger_name,
           pg_get_triggerdef(t.oid, true) AS trigger_definition,
           p.proname AS function_name,
           pg_get_functiondef(p.oid) AS function_definition
    FROM pg_trigger t
    JOIN pg_class c ON c.oid=t.tgrelid
    JOIN pg_namespace n ON n.oid=c.relnamespace
    JOIN pg_proc p ON p.oid=t.tgfoid
    WHERE n.nspname='public' AND c.relname='profiles'
      AND NOT t.tgisinternal
  ) x
),
helper_functions AS (
  SELECT jsonb_agg(to_jsonb(x) ORDER BY x.function_name, x.arguments) AS data
  FROM (
    SELECT p.proname AS function_name,
           pg_get_function_identity_arguments(p.oid) AS arguments,
           p.prosecdef AS security_definer,
           p.proconfig AS function_settings,
           pg_get_functiondef(p.oid) AS definition
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public'
      AND p.prokind='f'
      AND p.proname IN (
        'protect_sensitive_profile_fields',
        'protect_profile_fields',
        'is_admin_user',
        'is_not_banned'
      )
  ) x
),
profile_table_grants AS (
  SELECT jsonb_agg(to_jsonb(x) ORDER BY x.grantee, x.privilege_type) AS data
  FROM (
    SELECT grantee, privilege_type
    FROM information_schema.table_privileges
    WHERE table_schema='public' AND table_name='profiles'
      AND grantee IN ('anon','authenticated','PUBLIC')
  ) x
),
profile_column_grants AS (
  SELECT jsonb_agg(to_jsonb(x) ORDER BY x.grantee, x.column_name, x.privilege_type) AS data
  FROM (
    SELECT grantee, column_name, privilege_type
    FROM information_schema.column_privileges
    WHERE table_schema='public' AND table_name='profiles'
      AND column_name IN ('coins','is_admin','last_login_date','streak','study_seconds')
      AND grantee IN ('anon','authenticated','PUBLIC')
  ) x
),
related_routines AS (
  SELECT jsonb_agg(to_jsonb(x) ORDER BY x.function_name, x.arguments) AS data
  FROM (
    SELECT p.proname AS function_name,
           pg_get_function_identity_arguments(p.oid) AS arguments,
           p.prokind AS routine_kind,
           p.prosecdef AS security_definer,
           p.proconfig AS function_settings
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public'
      AND (p.proname ILIKE '%profile%'
        OR p.proname ILIKE '%coin%'
        OR p.proname ILIKE '%streak%'
        OR p.proname ILIKE '%reward%')
  ) x
)
SELECT '1_profile_columns' AS section, COALESCE(data,'[]'::jsonb) AS data FROM profile_columns
UNION ALL
SELECT '2_profile_rls_policies', COALESCE(data,'[]'::jsonb) FROM profile_policies
UNION ALL
SELECT '3_profile_triggers_and_trigger_functions', COALESCE(data,'[]'::jsonb) FROM profile_triggers
UNION ALL
SELECT '4_allowlisted_security_helper_function_definitions', COALESCE(data,'[]'::jsonb) FROM helper_functions
UNION ALL
SELECT '5_profile_table_grants', COALESCE(data,'[]'::jsonb) FROM profile_table_grants
UNION ALL
SELECT '6_reward_column_grants', COALESCE(data,'[]'::jsonb) FROM profile_column_grants
UNION ALL
SELECT '7_related_public_routine_names_and_security_flags', COALESCE(data,'[]'::jsonb) FROM related_routines
ORDER BY section;

