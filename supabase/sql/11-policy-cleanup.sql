-- ---------------------------------------------------------------------------
-- 11. Remove duplicate and superseded RLS policies
--
-- Each dropped policy was either identical to a kept policy, or superseded by
-- one that keeps the same access (is_admin_user() covers profile-flag admins too),
-- or was a neutralised loose insert policy from 07, 08 and 10.
--
-- Also drops "Auth users insert toppers": any signed-in user could add a
-- Hall of Fame entry. Toppers are written only from the admin panel, which
-- uses toppers_admin_all.
--
-- Verified with supabase/tests/regression-security.sql (21 checks, all PASS).
-- ---------------------------------------------------------------------------

-- profiles: keep profiles_select_own_or_admin, profiles_update_own_or_admin,
-- profiles_insert_own, "Admins can update all profiles"
DROP POLICY IF EXISTS "Users can update own profile" ON public.profiles;
DROP POLICY IF EXISTS "Users update own profile" ON public.profiles;
DROP POLICY IF EXISTS "Users can view own profile" ON public.profiles;
DROP POLICY IF EXISTS "Users insert own profile" ON public.profiles;

-- doubts: keep "Public read doubts", doubts_insert_auth, doubts_admin_modify
DROP POLICY IF EXISTS "Auth users insert doubts" ON public.doubts;
DROP POLICY IF EXISTS "doubts_select_all" ON public.doubts;
DROP POLICY IF EXISTS "Admin full doubts" ON public.doubts;
DROP POLICY IF EXISTS "Admin manage doubts" ON public.doubts;

-- submissions: keep submissions_insert_auth, submissions_select_own_or_admin, submissions_admin_all
DROP POLICY IF EXISTS "Anyone can submit forms" ON public.submissions;
DROP POLICY IF EXISTS "Auth users insert submissions" ON public.submissions;
DROP POLICY IF EXISTS "Admin read submissions" ON public.submissions;
DROP POLICY IF EXISTS "Admin manage submissions" ON public.submissions;

-- content tables: keep *_select_all (public) and *_admin_all (is_admin_user)
DROP POLICY IF EXISTS "Admin full tests" ON public.mock_tests;
DROP POLICY IF EXISTS "Admin manage mock_tests" ON public.mock_tests;
DROP POLICY IF EXISTS "Public read mock_tests" ON public.mock_tests;
DROP POLICY IF EXISTS "Public read tests" ON public.mock_tests;
DROP POLICY IF EXISTS "Admin full notices" ON public.notices;
DROP POLICY IF EXISTS "Admin manage notices" ON public.notices;
DROP POLICY IF EXISTS "Public read notices" ON public.notices;
DROP POLICY IF EXISTS "Admin full resources" ON public.resources;
DROP POLICY IF EXISTS "Admin manage resources" ON public.resources;
DROP POLICY IF EXISTS "Public read resources" ON public.resources;
DROP POLICY IF EXISTS "Admin full toppers" ON public.toppers;
DROP POLICY IF EXISTS "Admin manage toppers" ON public.toppers;
DROP POLICY IF EXISTS "Public read toppers" ON public.toppers;
DROP POLICY IF EXISTS "Auth users insert toppers" ON public.toppers;
