-- ---------------------------------------------------------------------------
-- 19. Security hardening (from the Supabase security and performance advisors)
--
-- 1. Trigger functions are not API endpoints. They only run when a table changes.
--    They were callable by anon and signed-in users through /rest/v1/rpc/...
--    EXECUTE is removed. PostgreSQL checks EXECUTE only when a trigger is created,
--    so the triggers keep working.
-- 2. Indexes for foreign keys that had none (faster deletes and joins).
--
-- Not changed here, on purpose:
--   - is_admin_user() and is_not_banned() are used inside RLS policies, so they keep
--     EXECUTE. They return a yes/no answer about the caller only.
--   - Admin and user RPCs (admin_*, claim_daily_login, submit_cbt_attempt, ...) keep
--     EXECUTE. Each checks auth.uid() or is_admin_user() inside the function.
--   - admin_emails and doubt_rewards have RLS on and no policies. Clients cannot
--     read or write them. Only SECURITY DEFINER code uses them.
-- ---------------------------------------------------------------------------

REVOKE ALL ON FUNCTION public.audit_admin_change() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.audit_profile_change() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.audit_submission_change() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.enforce_doubt_rate_limit() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.enforce_submission_rate_limit() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.notify_answer_verified() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.notify_doubt_answer() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_doubt_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_profile_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_profile_insert_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_sensitive_profile_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_submission_fields() FROM PUBLIC, anon, authenticated;

CREATE INDEX IF NOT EXISTS toppers_user_id_idx ON public.toppers (user_id);
CREATE INDEX IF NOT EXISTS reviews_user_id_idx ON public.reviews (user_id);
CREATE INDEX IF NOT EXISTS doubts_reply_to_id_idx ON public.doubts (reply_to_id);
CREATE INDEX IF NOT EXISTS doubts_user_id_idx ON public.doubts (user_id);
CREATE INDEX IF NOT EXISTS submissions_user_id_idx ON public.submissions (user_id);
CREATE INDEX IF NOT EXISTS cbt_attempts_test_id_idx ON public.cbt_attempts (test_id);
CREATE INDEX IF NOT EXISTS doubt_rewards_answer_id_idx ON public.doubt_rewards (answer_id);
