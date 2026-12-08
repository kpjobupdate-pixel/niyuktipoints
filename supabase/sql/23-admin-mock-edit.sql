-- Admins can edit a published CBT test: title, branch, duration and questions.
-- Answers go to mock_test_answer_keys, the protected table, the same way admin_create_mock_test saves them.
-- Run after 06-phase1-rewards-and-privacy.sql. Safe to run more than once.

create or replace function public.admin_update_mock_test(
  p_test_id uuid,
  p_title text,
  p_branch text,
  p_duration_mins integer,
  p_max_marks integer,
  p_questions jsonb
)
returns void
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_keys jsonb;
  v_clean jsonb;
begin
  if not public.is_admin_user() then
    raise exception 'Admin only' using errcode = '42501';
  end if;
  if p_title is null or char_length(pg_catalog.btrim(p_title)) < 3 then
    raise exception 'Title is required';
  end if;
  if p_duration_mins is null or p_duration_mins < 1 then
    raise exception 'Duration must be at least 1 minute';
  end if;
  if jsonb_typeof(p_questions) is distinct from 'array' or jsonb_array_length(p_questions) = 0 then
    raise exception 'At least one question is required';
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_questions) q
    where (q ->> 'ans') is null
       or (q ->> 'ans') !~ '^[0-3]$'
       or jsonb_typeof(q -> 'opts') is distinct from 'array'
       or jsonb_array_length(q -> 'opts') <> 4
  ) then
    raise exception 'Each question needs 4 options and a correct answer from 0 to 3';
  end if;

  select jsonb_agg((q ->> 'ans')::integer order by o), jsonb_agg((q - 'ans') order by o)
    into v_keys, v_clean
  from jsonb_array_elements(p_questions) with ordinality as x(q, o);

  update public.mock_tests
     set title = pg_catalog.btrim(p_title),
         branch = p_branch,
         duration_mins = p_duration_mins,
         max_marks = p_max_marks,
         questions = v_clean
   where id = p_test_id;
  if not found then
    raise exception 'Test not found';
  end if;

  insert into public.mock_test_answer_keys (test_id, answers)
  values (p_test_id, v_keys)
  on conflict (test_id) do update set answers = excluded.answers;
end;
$function$;

revoke all on function public.admin_update_mock_test(uuid, text, text, integer, integer, jsonb) from public, anon;
grant execute on function public.admin_update_mock_test(uuid, text, text, integer, integer, jsonb) to authenticated;
