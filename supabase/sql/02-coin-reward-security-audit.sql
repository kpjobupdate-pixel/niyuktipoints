-- NiyuktiPoints Phase 2: Coin & Reward Security Audit
-- READ-ONLY diagnostics. Safe to run in Supabase SQL Editor.
-- Do not make changes based only on this report; review the results first.

-- 1) Current profile coin/streak-related columns, types, defaults and nullability
SELECT column_name, data_type, column_default, is_nullable
FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = 'profiles'
  AND column_name IN ('id','coins','streak','last_login_date','study_seconds','is_admin')
ORDER BY ordinal_position;

-- 2) Every RLS policy on profiles (important: policies are permissive OR-ed)
SELECT policyname, permissive, roles, cmd, qual, with_check
FROM pg_policies
WHERE schemaname = 'public' AND tablename = 'profiles'
ORDER BY policyname;

-- 3) Profile triggers and exact trigger function definitions
SELECT t.tgname AS trigger_name,
       pg_get_triggerdef(t.oid, true) AS trigger_definition,
       p.proname AS function_name,
       pg_get_functiondef(p.oid) AS function_definition
FROM pg_trigger t
JOIN pg_class c ON c.oid = t.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_proc p ON p.oid = t.tgfoid
WHERE n.nspname = 'public' AND c.relname = 'profiles'
  AND NOT t.tgisinternal
ORDER BY t.tgname;

-- 4) List public routines by name/signature only.
-- Intentionally do NOT call pg_get_functiondef() across pg_proc here:
-- PostgreSQL aggregate routines (e.g. array_agg) caused the earlier error.
-- Function bodies are inspected separately only for selected ordinary routines.
SELECT p.proname AS function_name,
       pg_get_function_identity_arguments(p.oid) AS arguments,
       p.prosecdef AS security_definer,
       p.proconfig AS function_settings,
       p.prokind AS routine_kind
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND (p.proname ILIKE '%profile%'
       OR p.proname ILIKE '%coin%'
       OR p.proname ILIKE '%streak%'
       OR p.proname ILIKE '%reward%')
ORDER BY p.proname;

-- 5) Table-level client grants on profiles (SELECT/INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER)
SELECT grantee, privilege_type
FROM information_schema.table_privileges
WHERE table_schema = 'public' AND table_name = 'profiles'
  AND grantee IN ('anon','authenticated','PUBLIC')
ORDER BY grantee, privilege_type;

-- 6) Column-level client grants on reward-related profile fields
SELECT grantee, column_name, privilege_type
FROM information_schema.column_privileges
WHERE table_schema = 'public' AND table_name = 'profiles'
  AND column_name IN ('coins','streak','last_login_date','study_seconds','is_admin')
  AND grantee IN ('anon','authenticated','PUBLIC')
ORDER BY grantee, column_name, privilege_type;

-- 7) Full RLS expressions for profiles (run separately if the Results grid truncates text)
SELECT policyname, cmd, roles, permissive, qual AS using_expression,
       with_check AS check_expression
FROM pg_policies
WHERE schemaname = 'public' AND tablename = 'profiles'
ORDER BY cmd, policyname;

-- 8) Exact definitions for the known profile protection and policy helper functions.
-- Names are explicitly allow-listed to avoid aggregate routines such as array_agg.
SELECT p.proname AS function_name,
       pg_get_function_identity_arguments(p.oid) AS arguments,
       p.prosecdef AS security_definer,
       p.proconfig AS function_settings,
       pg_get_functiondef(p.oid) AS definition
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND p.prokind = 'f'
  AND p.proname IN (
    'protect_sensitive_profile_fields',
    'protect_profile_fields',
    'is_admin_user',
    'is_not_banned'
  )
ORDER BY p.proname, pg_get_function_identity_arguments(p.oid);
