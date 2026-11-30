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

-- 4) Public non-aggregate functions that mention profiles/coins/streak/admin.
-- pg_get_functiondef() errors on aggregate functions (for example array_agg),
-- so explicitly exclude aggregates before inspecting function bodies.
SELECT p.proname AS function_name,
       pg_get_function_identity_arguments(p.oid) AS arguments,
       p.prosecdef AS security_definer,
       p.proconfig AS function_settings,
       pg_get_functiondef(p.oid) AS definition
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND p.prokind <> 'a'
  AND (pg_get_functiondef(p.oid) ILIKE '%profiles%'
       OR pg_get_functiondef(p.oid) ILIKE '%coins%'
       OR pg_get_functiondef(p.oid) ILIKE '%streak%')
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
