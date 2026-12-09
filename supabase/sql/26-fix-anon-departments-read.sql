-- ---------------------------------------------------------------------------
-- 26. Fix: signed-out visitors could not read departments after migration 24.
--
-- The departments_select policy now also calls public.is_site_owner(). Migration 21
-- revoked EXECUTE on that function from anon, so anonymous reads failed with
-- "permission denied for function is_site_owner". The function only compares the
-- caller's JWT email with the owner address, so for anon it always returns false
-- and reveals nothing. Restoring EXECUTE for anon is therefore safe.
-- ---------------------------------------------------------------------------

GRANT EXECUTE ON FUNCTION public.is_site_owner() TO anon;
