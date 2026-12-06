-- NiyuktiPoints: Phase 1 security fixes
-- Scope:
--   1. Stop any signed-in user from reading every row in submissions (phone, email, details).
--   2. Lock reward fields (coins, streak, last_login_date) so only trusted RPCs can change them.
--   3. Move CBT answer keys out of mock_tests into a table that clients cannot read.
--   4. Atomic, server-side daily login, CBT completion, submission approval, and test creation.
-- Safe to re-run: uses IF EXISTS / IF NOT EXISTS / CREATE OR REPLACE.

-- ---------------------------------------------------------------------------
-- 1. Submissions privacy
-- Policies are OR-ed. "Users view own submissions" used auth.uid() IS NOT NULL,
-- which let every signed-in user read every submission. Own-or-admin policy stays.
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "Users view own submissions" ON public.submissions;

-- ---------------------------------------------------------------------------
-- 2. Reward protection triggers
-- Trusted RPCs set app.reward_write = 'on' for the current transaction only.
-- Direct client updates never set it, so they stay blocked.
-- ---------------------------------------------------------------------------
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

    IF COALESCE(pg_catalog.current_setting('app.reward_write', true), '') IS DISTINCT FROM 'on' THEN
      NEW.coins := OLD.coins;
      NEW.streak := OLD.streak;
      NEW.last_login_date := OLD.last_login_date;
    END IF;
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

    IF COALESCE(pg_catalog.current_setting('app.reward_write', true), '') IS DISTINCT FROM 'on' THEN
      IF NEW.coins > OLD.coins + 25 THEN
        NEW.coins := OLD.coins;
      END IF;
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

-- ---------------------------------------------------------------------------
-- 3. CBT answer keys
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.mock_test_answer_keys (
  test_id uuid PRIMARY KEY REFERENCES public.mock_tests(id) ON DELETE CASCADE,
  answers jsonb NOT NULL
);

ALTER TABLE public.mock_test_answer_keys ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.mock_test_answer_keys FROM anon;

DROP POLICY IF EXISTS "Admin manage answer keys" ON public.mock_test_answer_keys;
CREATE POLICY "Admin manage answer keys"
  ON public.mock_test_answer_keys
  FOR ALL
  TO authenticated
  USING (public.is_admin_user())
  WITH CHECK (public.is_admin_user());

-- Copy existing answers out of mock_tests.questions (index of correct option, -1 if missing).
INSERT INTO public.mock_test_answer_keys (test_id, answers)
SELECT
  t.id,
  COALESCE(
    (
      SELECT jsonb_agg(COALESCE(NULLIF(q ->> 'ans', '')::integer, -1) ORDER BY o)
      FROM jsonb_array_elements(t.questions) WITH ORDINALITY AS x(q, o)
    ),
    '[]'::jsonb
  )
FROM public.mock_tests t
WHERE jsonb_typeof(t.questions) = 'array'
ON CONFLICT (test_id) DO NOTHING;

-- Remove answers from the public mock_tests rows (only where a key now exists).
UPDATE public.mock_tests t
SET questions = (
  SELECT COALESCE(jsonb_agg(q - 'ans' ORDER BY o), '[]'::jsonb)
  FROM jsonb_array_elements(t.questions) WITH ORDINALITY AS x(q, o)
)
WHERE jsonb_typeof(t.questions) = 'array'
  AND EXISTS (SELECT 1 FROM public.mock_test_answer_keys k WHERE k.test_id = t.id)
  AND EXISTS (SELECT 1 FROM jsonb_array_elements(t.questions) e WHERE e ? 'ans');

-- ---------------------------------------------------------------------------
-- 4. CBT attempts (one coin reward per user per test)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.cbt_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  test_id uuid NOT NULL REFERENCES public.mock_tests(id) ON DELETE CASCADE,
  score integer NOT NULL DEFAULT 0,
  total integer NOT NULL DEFAULT 0,
  coins_awarded integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS cbt_attempts_one_reward_per_test
  ON public.cbt_attempts (user_id, test_id)
  WHERE coins_awarded > 0;

ALTER TABLE public.cbt_attempts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.cbt_attempts FROM anon;
REVOKE INSERT, UPDATE, DELETE ON public.cbt_attempts FROM authenticated;

DROP POLICY IF EXISTS "Users read own cbt attempts" ON public.cbt_attempts;
CREATE POLICY "Users read own cbt attempts"
  ON public.cbt_attempts
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id OR public.is_admin_user());

-- ---------------------------------------------------------------------------
-- 5. RPC: daily login reward (once per calendar day, IST)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.claim_daily_login()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_today date := (pg_catalog.now() AT TIME ZONE 'Asia/Kolkata')::date;
  v_profile public.profiles%ROWTYPE;
  v_max integer := 500;
  v_streak integer;
  v_coins integer;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Sign in required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_profile FROM public.profiles WHERE id = v_uid FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found';
  END IF;

  IF v_profile.last_login_date = v_today THEN
    RETURN jsonb_build_object('awarded', false, 'coins', v_profile.coins, 'streak', v_profile.streak);
  END IF;

  IF v_profile.last_login_date = v_today - 1 THEN
    v_streak := COALESCE(v_profile.streak, 1) + 1;
  ELSE
    v_streak := 1;
  END IF;

  SELECT COALESCE(s.max_coins, 500) INTO v_max FROM public.site_settings s WHERE s.id = 1;
  v_max := COALESCE(v_max, 500);

  PERFORM set_config('app.reward_write', 'on', true);
  UPDATE public.profiles
  SET coins = LEAST(COALESCE(coins, 50) + 5, v_max),
      streak = v_streak,
      last_login_date = v_today
  WHERE id = v_uid
  RETURNING coins INTO v_coins;
  PERFORM set_config('app.reward_write', 'off', true);

  RETURN jsonb_build_object('awarded', true, 'coins', v_coins, 'streak', v_streak);
END;
$function$;

-- ---------------------------------------------------------------------------
-- 6. RPC: CBT submission (server-side grading, reward once per test)
-- Returns the correct answers after submission so the student can see analysis.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.submit_cbt_attempt(p_test_id uuid, p_answers integer[])
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_active boolean;
  v_answers jsonb;
  v_total integer;
  v_score integer := 0;
  v_i integer;
  v_given integer;
  v_expected integer;
  v_rewarded boolean;
  v_reward integer := 0;
  v_max integer := 500;
  v_coins integer;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Sign in required' USING ERRCODE = '42501';
  END IF;

  SELECT COALESCE(t.is_active, true), k.answers
    INTO v_active, v_answers
  FROM public.mock_tests t
  JOIN public.mock_test_answer_keys k ON k.test_id = t.id
  WHERE t.id = p_test_id;

  IF NOT FOUND OR NOT v_active THEN
    RAISE EXCEPTION 'Test not available';
  END IF;

  v_total := jsonb_array_length(v_answers);
  IF COALESCE(cardinality(p_answers), 0) > v_total THEN
    RAISE EXCEPTION 'Too many answers for this test';
  END IF;

  FOR v_i IN 1..v_total LOOP
    v_expected := (v_answers ->> (v_i - 1))::integer;
    v_given := CASE
      WHEN p_answers IS NOT NULL AND cardinality(p_answers) >= v_i THEN p_answers[v_i]
      ELSE NULL
    END;
    IF v_given IS NOT NULL AND v_given = v_expected THEN
      v_score := v_score + 1;
    END IF;
  END LOOP;

  SELECT EXISTS (
    SELECT 1 FROM public.cbt_attempts
    WHERE user_id = v_uid AND test_id = p_test_id AND coins_awarded > 0
  ) INTO v_rewarded;

  IF NOT v_rewarded THEN
    SELECT COALESCE(s.cbt_reward_coins, 15), COALESCE(s.max_coins, 500)
      INTO v_reward, v_max
    FROM public.site_settings s
    WHERE s.id = 1;

    PERFORM set_config('app.reward_write', 'on', true);
    UPDATE public.profiles
    SET coins = LEAST(COALESCE(coins, 50) + v_reward, v_max)
    WHERE id = v_uid
    RETURNING coins INTO v_coins;
    PERFORM set_config('app.reward_write', 'off', true);
  ELSE
    v_reward := 0;
    SELECT p.coins INTO v_coins FROM public.profiles p WHERE p.id = v_uid;
  END IF;

  INSERT INTO public.cbt_attempts (user_id, test_id, score, total, coins_awarded)
  VALUES (v_uid, p_test_id, v_score, v_total, v_reward);

  RETURN jsonb_build_object(
    'score', v_score,
    'total', v_total,
    'coins_awarded', v_reward,
    'coins', v_coins,
    'correct_answers', v_answers
  );
END;
$function$;

-- ---------------------------------------------------------------------------
-- 7. RPC: admin approves a submission and credits coins (atomic, once)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.admin_approve_submission(p_submission_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_sub public.submissions%ROWTYPE;
  v_reward integer := 25;
  v_max integer := 500;
  v_coins integer;
BEGIN
  IF NOT public.is_admin_user() THEN
    RAISE EXCEPTION 'Admin only' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_sub FROM public.submissions WHERE id = p_submission_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Submission not found';
  END IF;

  IF v_sub.status = 'approved' THEN
    RETURN jsonb_build_object('awarded', false, 'reason', 'already_approved');
  END IF;

  UPDATE public.submissions SET status = 'approved' WHERE id = p_submission_id;

  IF v_sub.user_id IS NULL THEN
    RETURN jsonb_build_object('awarded', false, 'reason', 'no_user');
  END IF;

  SELECT COALESCE(s.submission_reward_coins, 25), COALESCE(s.max_coins, 500)
    INTO v_reward, v_max
  FROM public.site_settings s
  WHERE s.id = 1;

  PERFORM set_config('app.reward_write', 'on', true);
  UPDATE public.profiles
  SET coins = LEAST(COALESCE(coins, 50) + v_reward, v_max)
  WHERE id = v_sub.user_id
  RETURNING coins INTO v_coins;
  PERFORM set_config('app.reward_write', 'off', true);

  RETURN jsonb_build_object('awarded', true, 'coins', v_coins, 'reward', v_reward);
END;
$function$;

-- ---------------------------------------------------------------------------
-- 8. RPC: admin creates a CBT test; answers go to the protected key table
-- p_questions: [{ "q": "...", "opts": ["a","b","c","d"], "ans": 0-3 }, ...]
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.admin_create_mock_test(
  p_title text,
  p_branch text,
  p_duration_mins integer,
  p_max_marks integer,
  p_questions jsonb
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_id uuid;
  v_keys jsonb;
  v_clean jsonb;
BEGIN
  IF NOT public.is_admin_user() THEN
    RAISE EXCEPTION 'Admin only' USING ERRCODE = '42501';
  END IF;

  IF jsonb_typeof(p_questions) IS DISTINCT FROM 'array' OR jsonb_array_length(p_questions) = 0 THEN
    RAISE EXCEPTION 'At least one question is required';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM jsonb_array_elements(p_questions) q
    WHERE NOT (q ? 'ans')
       OR (q ->> 'ans') IS NULL
       OR (q ->> 'ans') !~ '^[0-3]$'
       OR jsonb_typeof(q -> 'opts') IS DISTINCT FROM 'array'
       OR jsonb_array_length(q -> 'opts') <> 4
  ) THEN
    RAISE EXCEPTION 'Each question needs 4 options and a correct answer from 0 to 3';
  END IF;

  SELECT
    jsonb_agg((q ->> 'ans')::integer ORDER BY o),
    jsonb_agg((q - 'ans') ORDER BY o)
    INTO v_keys, v_clean
  FROM jsonb_array_elements(p_questions) WITH ORDINALITY AS x(q, o);

  INSERT INTO public.mock_tests (title, branch, duration_mins, max_marks, questions)
  VALUES (p_title, p_branch, p_duration_mins, p_max_marks, v_clean)
  RETURNING id INTO v_id;

  INSERT INTO public.mock_test_answer_keys (test_id, answers)
  VALUES (v_id, v_keys);

  RETURN v_id;
END;
$function$;

-- ---------------------------------------------------------------------------
-- 9. Function privileges: only signed-in users may call the RPCs above
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION public.claim_daily_login() FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.submit_cbt_attempt(uuid, integer[]) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_approve_submission(uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_create_mock_test(text, text, integer, integer, jsonb) FROM PUBLIC, anon;

GRANT EXECUTE ON FUNCTION public.claim_daily_login() TO authenticated;
GRANT EXECUTE ON FUNCTION public.submit_cbt_attempt(uuid, integer[]) TO authenticated;
GRANT EXECUTE ON FUNCTION public.admin_approve_submission(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.admin_create_mock_test(text, text, integer, integer, jsonb) TO authenticated;

-- ---------------------------------------------------------------------------
-- 10. Profile policy recursion fix
-- The "Users can view own profile" and "Admins can update all profiles" policies
-- queried public.profiles inside their own policy. That caused
-- "infinite recursion detected in policy for relation profiles" for every
-- signed-in profile SELECT and UPDATE. Both now use is_admin_user(), which
-- runs as SECURITY DEFINER and does not re-enter RLS.
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "Users can view own profile" ON public.profiles;
CREATE POLICY "Users can view own profile"
  ON public.profiles
  FOR SELECT
  TO public
  USING ((auth.uid() = id) OR public.is_admin_user());

DROP POLICY IF EXISTS "Admins can update all profiles" ON public.profiles;
CREATE POLICY "Admins can update all profiles"
  ON public.profiles
  FOR UPDATE
  TO public
  USING (public.is_admin_user());

-- ---------------------------------------------------------------------------
-- 11. Profiles privacy
-- Removes "Public read profiles" (USING true), which let anyone, including
-- logged-out visitors, read every profile row (email, coins, is_admin).
-- The frontend only reads the signed-in user's own profile, and admins keep
-- access through is_admin_user().
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "Public read profiles" ON public.profiles;

-- ---------------------------------------------------------------------------
-- 12. Study time is recorded on the server
-- The browser only reports seconds. record_study_time credits at most the
-- wall-clock time since the last sync (+5 s slack) and at most 120 s per call.
-- Direct client writes to study_seconds and study_synced_at are reset by the
-- triggers. Admin edits are unaffected (is_admin_user() bypass).
-- ---------------------------------------------------------------------------
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS study_synced_at timestamptz;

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

    IF COALESCE(pg_catalog.current_setting('app.reward_write', true), '') IS DISTINCT FROM 'on' THEN
      NEW.coins := OLD.coins;
      NEW.streak := OLD.streak;
      NEW.last_login_date := OLD.last_login_date;
      NEW.study_synced_at := OLD.study_synced_at;
    END IF;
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

    IF COALESCE(pg_catalog.current_setting('app.reward_write', true), '') IS DISTINCT FROM 'on' THEN
      IF NEW.coins > OLD.coins + 25 THEN
        NEW.coins := OLD.coins;
      END IF;
      -- Study time changes only through record_study_time (reward_write = 'on').
      NEW.study_seconds := OLD.study_seconds;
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

CREATE OR REPLACE FUNCTION public.record_study_time(p_seconds integer)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_now timestamptz := pg_catalog.now();
  v_last timestamptz;
  v_total bigint;
  v_elapsed integer;
  v_credit integer;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Sign in required' USING ERRCODE = '42501';
  END IF;
  IF p_seconds IS NULL OR p_seconds < 0 THEN
    RAISE EXCEPTION 'Invalid study time';
  END IF;

  SELECT p.study_synced_at INTO v_last
  FROM public.profiles p
  WHERE p.id = v_uid
  FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found';
  END IF;

  -- First sync gets one full chunk; later syncs credit only the wall-clock time since the last one (+5 s slack).
  v_elapsed := CASE WHEN v_last IS NULL THEN 120
                    ELSE FLOOR(EXTRACT(EPOCH FROM (v_now - v_last)))::integer END;
  v_credit := GREATEST(0, LEAST(p_seconds, v_elapsed + 5, 120));

  PERFORM set_config('app.reward_write', 'on', true);
  UPDATE public.profiles
  SET study_seconds = COALESCE(study_seconds, 0) + v_credit,
      study_synced_at = v_now
  WHERE id = v_uid
  RETURNING study_seconds INTO v_total;
  PERFORM set_config('app.reward_write', 'off', true);

  RETURN jsonb_build_object('study_seconds', v_total, 'credited', v_credit);
END;
$function$;

REVOKE ALL ON FUNCTION public.record_study_time(integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.record_study_time(integer) TO authenticated;
