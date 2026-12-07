-- ---------------------------------------------------------------------------
-- 15. Leaderboard without emails
--
-- Students cannot read other students' profile rows (RLS), so the leaderboard
-- comes from a SECURITY DEFINER function that returns only:
--   rank_no, display_name (full name, or "Student"), branch, coins, study_hours
-- It never returns email, id, ban reason or any other profile field.
-- Admins and currently banned accounts are left out.
-- Only signed-in users can call it (no anon access).
-- Tested in a rolled-back transaction (see the checks in the commit message).
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.get_leaderboard(p_limit integer DEFAULT 20)
RETURNS TABLE (rank_no bigint, display_name text, branch text, coins bigint, study_hours numeric)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT
    row_number() OVER (ORDER BY p.coins DESC, p.study_seconds DESC, p.id) AS rank_no,
    COALESCE(NULLIF(pg_catalog.btrim(p.full_name), ''), 'Student') AS display_name,
    p.branch,
    p.coins::bigint AS coins,
    pg_catalog.round(COALESCE(p.study_seconds, 0) / 3600.0, 1) AS study_hours
  FROM public.profiles p
  WHERE NOT p.is_admin
    AND (p.banned_until IS NULL OR p.banned_until <= pg_catalog.now())
  ORDER BY p.coins DESC, p.study_seconds DESC, p.id
  LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 20), 100));
$function$;

REVOKE ALL ON FUNCTION public.get_leaderboard(integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_leaderboard(integer) TO authenticated;
