-- ---------------------------------------------------------------------------
-- 12. Academic doubts: answers, verified solution and server-side reward
--
-- Model (chosen option):
-- - Anyone signed in can answer a doubt. An answer is a doubts row with
--   entry_type = 'answer', reply_to_id = the question id and the text in answer.
-- - Only the question owner (or an admin) can mark one answer as the verified
--   solution, through mark_doubt_solution(). Clients cannot set the flag.
-- - The answer author gets site_settings.doubt_answer_reward_coins (default 10),
--   capped at max_coins. Each question pays out once, even if the solution is
--   changed later. Authors cannot mark their own answers.
-- - Non-admin inserts: answers must reply to an existing question; anything
--   else is stored as a question. is_verified_solution is always false on insert.
-- ---------------------------------------------------------------------------

ALTER TABLE public.site_settings ADD COLUMN IF NOT EXISTS doubt_answer_reward_coins integer NOT NULL DEFAULT 10;

CREATE TABLE IF NOT EXISTS public.doubt_rewards (
  doubt_id uuid PRIMARY KEY REFERENCES public.doubts(id) ON DELETE CASCADE,
  answer_id uuid REFERENCES public.doubts(id) ON DELETE SET NULL,
  user_id uuid NOT NULL,
  coins integer NOT NULL CHECK (coins >= 0),
  awarded_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.doubt_rewards ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.doubt_rewards FROM anon, authenticated;

CREATE OR REPLACE FUNCTION public.protect_doubt_fields()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_name text;
  v_branch text;
BEGIN
  SELECT NULLIF(btrim(p.full_name), ''), NULLIF(btrim(p.branch), '')
    INTO v_name, v_branch
  FROM public.profiles p
  WHERE p.id = NEW.user_id;

  NEW.user_name := COALESCE(NULLIF(btrim(NEW.user_name), ''), v_name, 'Student');
  NEW.student_name := COALESCE(NULLIF(btrim(NEW.student_name), ''), NEW.user_name);
  NEW.branch_sem := COALESCE(NULLIF(btrim(NEW.branch_sem), ''), v_branch, 'Diploma');
  NEW.question_image_url := COALESCE(NEW.question_image_url, '');

  IF NOT public.is_admin_user() THEN
    IF TG_OP = 'INSERT' THEN
      NEW.is_verified_solution := false;
      IF NEW.entry_type = 'answer' THEN
        IF NEW.reply_to_id IS NULL OR NOT EXISTS (
          SELECT 1 FROM public.doubts d WHERE d.id = NEW.reply_to_id AND d.entry_type = 'doubt'
        ) THEN
          RAISE EXCEPTION 'An answer must reply to an existing doubt' USING ERRCODE = '23514';
        END IF;
      ELSE
        NEW.entry_type := 'doubt';
        NEW.reply_to_id := NULL;
      END IF;
    ELSE
      IF COALESCE(pg_catalog.current_setting('app.doubt_solution_write', true), '') IS DISTINCT FROM 'on' THEN
        NEW.is_verified_solution := OLD.is_verified_solution;
      END IF;
      NEW.entry_type := OLD.entry_type;
      NEW.reply_to_id := OLD.reply_to_id;
      NEW.user_id := OLD.user_id;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION public.mark_doubt_solution(p_answer_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_answer public.doubts%ROWTYPE;
  v_question public.doubts%ROWTYPE;
  v_amount integer;
  v_max integer;
  v_before bigint;
  v_after bigint;
  v_awarded boolean := false;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Sign in required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_answer FROM public.doubts WHERE id = p_answer_id AND entry_type = 'answer' FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Answer not found';
  END IF;

  SELECT * INTO v_question FROM public.doubts WHERE id = v_answer.reply_to_id AND entry_type = 'doubt' FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Question not found';
  END IF;

  IF v_question.user_id IS DISTINCT FROM v_uid AND NOT public.is_admin_user() THEN
    RAISE EXCEPTION 'Only the question owner can mark a solution' USING ERRCODE = '42501';
  END IF;

  IF v_answer.user_id IS NOT DISTINCT FROM v_question.user_id THEN
    RAISE EXCEPTION 'You cannot mark your own answer';
  END IF;

  PERFORM set_config('app.doubt_solution_write', 'on', true);
  UPDATE public.doubts
  SET is_verified_solution = (id = p_answer_id)
  WHERE reply_to_id = v_question.id AND entry_type = 'answer';
  PERFORM set_config('app.doubt_solution_write', 'off', true);

  IF NOT EXISTS (SELECT 1 FROM public.doubt_rewards WHERE doubt_id = v_question.id) THEN
    v_amount := COALESCE((SELECT doubt_answer_reward_coins FROM public.site_settings WHERE id = 1), 10);
    v_max := COALESCE((SELECT max_coins FROM public.site_settings WHERE id = 1), 500);

    SELECT coins INTO v_before FROM public.profiles WHERE id = v_answer.user_id FOR UPDATE;

    PERFORM set_config('app.reward_write', 'on', true);
    UPDATE public.profiles
    SET coins = LEAST(COALESCE(coins, 0) + v_amount, v_max)
    WHERE id = v_answer.user_id
    RETURNING coins INTO v_after;
    PERFORM set_config('app.reward_write', 'off', true);

    INSERT INTO public.doubt_rewards (doubt_id, answer_id, user_id, coins)
    VALUES (v_question.id, p_answer_id, v_answer.user_id, GREATEST(0, v_after - COALESCE(v_before, 0)));
    v_awarded := true;
  END IF;

  RETURN jsonb_build_object('solution_id', p_answer_id, 'awarded', v_awarded);
END;
$function$;

REVOKE ALL ON FUNCTION public.mark_doubt_solution(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.mark_doubt_solution(uuid) TO authenticated;
