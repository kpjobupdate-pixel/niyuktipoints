-- ---------------------------------------------------------------------------
-- 10. Banned users cannot update their own profile
--
-- Problem: profiles UPDATE policies are OR-combined. "Users can update own
--   profile" (auth.uid() = id) and "Users update own profile" had no ban check,
--   so a banned user could still update their own profile row through the API.
--   The ban check existed only in profiles_update_own_or_admin.
-- Fix: neutralise the two unbanned policies. Remaining UPDATE paths are
--   profiles_update_own_or_admin ((own row AND not banned) OR admin) and
--   "Admins can update all profiles" (admin).
-- Tested in a rolled-back transaction: banned self-update 1 -> 0,
--   normal user self-update 1, owner self-update 1, banned user still 0.
-- ---------------------------------------------------------------------------

ALTER POLICY "Users can update own profile" ON public.profiles USING (false) WITH CHECK (false);
ALTER POLICY "Users update own profile" ON public.profiles USING (public.is_admin_user());
