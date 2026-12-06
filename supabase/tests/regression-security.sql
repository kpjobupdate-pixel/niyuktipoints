-- ---------------------------------------------------------------------------
-- Security regression checks for NiyuktiPoints.
-- Run in the Supabase SQL editor (or execute_sql). Everything runs inside a
-- transaction that ends with ROLLBACK, so no data is kept.
-- Expected: every row shows PASS.
-- ---------------------------------------------------------------------------
BEGIN;
CREATE TEMP TABLE t (check_name text, status text, detail text) ON COMMIT DROP;
DO $t$
DECLARE
  v_owner uuid := '8aa8e8c6-82d5-48ae-8843-65f10a159dad';
  v_user uuid := gen_random_uuid();
  n int; v_cnt bigint; v_err text; v_coins bigint; v_seconds bigint; v_flag boolean; v_text text;
BEGIN
  PERFORM set_config('request.jwt.claims', '', true);
  INSERT INTO auth.users (id, email, aud, role, raw_user_meta_data)
  VALUES (v_user, 'regression-test@example.com', 'authenticated', 'authenticated', '{"full_name":"Regression Test"}'::jsonb);

  SET LOCAL ROLE anon; SELECT count(*) INTO v_cnt FROM public.profiles; RESET ROLE;
  INSERT INTO t VALUES ('R1 anon reads profiles', CASE WHEN v_cnt = 0 THEN 'PASS' ELSE 'FAIL' END, v_cnt::text);

  SET LOCAL ROLE anon;
  BEGIN INSERT INTO public.doubts (user_id, user_name, entry_type, subject, question) VALUES (v_user, 'x', 'doubt', 'S', 'anon question here'); v_err := 'OK';
  EXCEPTION WHEN others THEN v_err := 'ERR'; END;
  RESET ROLE;
  INSERT INTO t VALUES ('R2 anon inserts doubt (expect ERR)', CASE WHEN v_err = 'ERR' THEN 'PASS' ELSE 'FAIL' END, v_err);

  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_owner, 'role', 'authenticated', 'email', 'princeji9305@gmail.com')::text, true);
  SET LOCAL ROLE authenticated; SELECT count(*) INTO v_cnt FROM public.profiles; RESET ROLE;
  INSERT INTO t VALUES ('R3 owner sees all profiles (expect >=2)', CASE WHEN v_cnt >= 2 THEN 'PASS' ELSE 'FAIL' END, v_cnt::text);

  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_user, 'role', 'authenticated', 'email', 'regression-test@example.com')::text, true);
  SET LOCAL ROLE authenticated; SELECT count(*) INTO v_cnt FROM public.profiles; RESET ROLE;
  INSERT INTO t VALUES ('R4 normal user sees only own profile (expect 1)', CASE WHEN v_cnt = 1 THEN 'PASS' ELSE 'FAIL' END, v_cnt::text);

  SET LOCAL ROLE authenticated; UPDATE public.profiles SET full_name = full_name WHERE id = v_owner; GET DIAGNOSTICS n = ROW_COUNT; RESET ROLE;
  INSERT INTO t VALUES ('R5 normal user updates owner profile (expect 0)', CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END, n::text);

  SET LOCAL ROLE authenticated; UPDATE public.profiles SET full_name = full_name WHERE id = v_user; GET DIAGNOSTICS n = ROW_COUNT; RESET ROLE;
  INSERT INTO t VALUES ('R6 normal user updates own profile (expect 1)', CASE WHEN n = 1 THEN 'PASS' ELSE 'FAIL' END, n::text);

  SET LOCAL ROLE authenticated; UPDATE public.profiles SET coins = 999999, is_admin = true WHERE id = v_user; RESET ROLE;
  SELECT coins, is_admin INTO v_coins, v_flag FROM public.profiles WHERE id = v_user;
  INSERT INTO t VALUES ('R7 direct coins/is_admin write ignored', CASE WHEN v_coins < 999999 AND v_flag = false THEN 'PASS' ELSE 'FAIL' END, v_coins::text || ' / ' || v_flag::text);

  SET LOCAL ROLE authenticated; UPDATE public.profiles SET study_seconds = 999999 WHERE id = v_user; RESET ROLE;
  SELECT study_seconds INTO v_seconds FROM public.profiles WHERE id = v_user;
  INSERT INTO t VALUES ('R8 direct study_seconds write ignored', CASE WHEN v_seconds < 999999 THEN 'PASS' ELSE 'FAIL' END, v_seconds::text);

  SET LOCAL ROLE authenticated; SELECT (public.record_study_time(30))->>'credited' INTO v_text; RESET ROLE;
  INSERT INTO t VALUES ('R9 record_study_time RPC credits (expect 30)', CASE WHEN v_text = '30' THEN 'PASS' ELSE 'FAIL' END, COALESCE(v_text, 'null'));

  SET LOCAL ROLE authenticated;
  BEGIN INSERT INTO public.doubts (user_id, user_name, entry_type, subject, question) VALUES (v_user, 'Regression Test', 'doubt', 'Reg', 'Regression question text'); v_err := 'OK';
  EXCEPTION WHEN others THEN v_err := 'ERR: ' || SQLERRM; END;
  RESET ROLE;
  INSERT INTO t VALUES ('R10 user posts own doubt (expect OK)', CASE WHEN v_err = 'OK' THEN 'PASS' ELSE 'FAIL' END, v_err);

  SET LOCAL ROLE authenticated;
  BEGIN INSERT INTO public.doubts (user_id, user_name, entry_type, subject, question) VALUES (v_owner, 'spoof', 'doubt', 'S', 'spoofed question text'); v_err := 'OK';
  EXCEPTION WHEN others THEN v_err := 'ERR'; END;
  RESET ROLE;
  INSERT INTO t VALUES ('R11 user spoofs doubt for owner (expect ERR)', CASE WHEN v_err = 'ERR' THEN 'PASS' ELSE 'FAIL' END, v_err);

  SET LOCAL ROLE authenticated;
  BEGIN INSERT INTO public.submissions (user_id, user_email, submission_type, title, url, notes, status) VALUES (v_user, 'regression-test@example.com', 'resource', 'Reg', 'https://example.com/r.pdf', 'Reg', 'pending'); v_err := 'OK';
  EXCEPTION WHEN others THEN v_err := 'ERR: ' || SQLERRM; END;
  RESET ROLE;
  INSERT INTO t VALUES ('R12 user submits own resource (expect OK)', CASE WHEN v_err = 'OK' THEN 'PASS' ELSE 'FAIL' END, v_err);

  SET LOCAL ROLE authenticated;
  BEGIN INSERT INTO public.submissions (user_id, user_email, submission_type, title, notes, status) VALUES (v_owner, 'x@example.com', 'resource', 'Spoof', 'Spoof', 'pending'); v_err := 'OK';
  EXCEPTION WHEN others THEN v_err := 'ERR'; END;
  RESET ROLE;
  INSERT INTO t VALUES ('R13 user submits as owner (expect ERR)', CASE WHEN v_err = 'ERR' THEN 'PASS' ELSE 'FAIL' END, v_err);

  SET LOCAL ROLE authenticated;
  BEGIN INSERT INTO public.toppers (name, score, branch, photo) VALUES ('Fake', '100', 'CSE', ''); v_err := 'OK';
  EXCEPTION WHEN others THEN v_err := 'ERR'; END;
  RESET ROLE;
  INSERT INTO t VALUES ('R14 user inserts toppers (expect ERR)', CASE WHEN v_err = 'ERR' THEN 'PASS' ELSE 'FAIL' END, v_err);

  SET LOCAL ROLE authenticated;
  BEGIN PERFORM 1 FROM public.admin_emails; v_err := 'READABLE';
  EXCEPTION WHEN others THEN v_err := 'ERR'; END;
  RESET ROLE;
  INSERT INTO t VALUES ('R15 user reads admin_emails (expect ERR)', CASE WHEN v_err = 'ERR' THEN 'PASS' ELSE 'FAIL' END, v_err);

  SET LOCAL ROLE authenticated; UPDATE public.notices SET title = title WHERE true; GET DIAGNOSTICS n = ROW_COUNT; RESET ROLE;
  INSERT INTO t VALUES ('R16 user updates notices (expect 0)', CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END, n::text);

  INSERT INTO t VALUES ('R17a is_admin_user for normal user (expect false)', CASE WHEN public.is_admin_user() = false THEN 'PASS' ELSE 'FAIL' END, public.is_admin_user()::text);
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_owner, 'role', 'authenticated', 'email', 'princeji9305@gmail.com')::text, true);
  INSERT INTO t VALUES ('R17b is_admin_user for owner (expect true)', CASE WHEN public.is_admin_user() = true THEN 'PASS' ELSE 'FAIL' END, public.is_admin_user()::text);

  UPDATE public.profiles SET banned_until = now() + interval '1 day' WHERE id = v_user;
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_user, 'role', 'authenticated', 'email', 'regression-test@example.com')::text, true);
  SET LOCAL ROLE authenticated; UPDATE public.profiles SET full_name = full_name WHERE id = v_user; GET DIAGNOSTICS n = ROW_COUNT; RESET ROLE;
  INSERT INTO t VALUES ('R18 banned user self-update (expect 0)', CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END, n::text);
END
$t$;
SELECT check_name, status, detail FROM t ORDER BY check_name;
ROLLBACK;
