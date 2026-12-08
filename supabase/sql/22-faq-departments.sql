-- FAQ and engineering departments become rows the owner can add, edit, hide and delete.
-- Public visitors see only active rows (RLS). Admins see and change everything.
-- The site keeps its static markup as a fallback if these queries fail.

create table if not exists public.faq_items (
  id uuid primary key default gen_random_uuid(),
  question text not null check (char_length(question) between 3 and 300),
  answer text not null check (char_length(answer) between 3 and 2000),
  sort_order integer not null default 0 check (sort_order between 0 and 999),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.departments (
  id uuid primary key default gen_random_uuid(),
  code text not null check (char_length(code) between 1 and 12),
  title text not null check (char_length(title) between 3 and 80),
  library_branch text not null check (library_branch in (
    'Electrical Engineering', 'Mechanical Engineering', 'Civil Engineering', 'Computer Science'
  )),
  description text not null check (char_length(description) between 3 and 300),
  image_url text,
  sort_order integer not null default 0 check (sort_order between 0 and 999),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.faq_items enable row level security;
alter table public.departments enable row level security;

drop policy if exists faq_items_select on public.faq_items;
create policy faq_items_select on public.faq_items
  for select using (is_active or is_admin_user());

drop policy if exists faq_items_admin_write on public.faq_items;
create policy faq_items_admin_write on public.faq_items
  for all using (is_admin_user()) with check (is_admin_user());

drop policy if exists departments_select on public.departments;
create policy departments_select on public.departments
  for select using (is_active or is_admin_user());

drop policy if exists departments_admin_write on public.departments;
create policy departments_admin_write on public.departments
  for all using (is_admin_user()) with check (is_admin_user());

-- Seed the current static content once, so the public page does not change on deploy.
insert into public.faq_items (question, answer, sort_order)
select v.q, v.a, v.o from (values
  (1, 'Do I need a password?', 'No. You sign in with your Google account. NiyuktiPoints never sees or stores your Google password.'),
  (2, 'How do I earn coins?', 'You earn coins from CBT mock tests, from study notes approved by the Administrator, when your answer is chosen as the solution to a doubt, and from the daily login reward.'),
  (3, 'How do I submit study notes?', 'Sign in, then use the form at the bottom of the Study Library. Paste a direct https link to your PDF or Drive file. The Administrator reviews each submission, and reward coins are added after approval.'),
  (4, 'Can I install the app on my phone?', 'Yes. In Chrome or Safari, open the browser menu and choose "Add to Home Screen" or "Install app". The app opens without a connection, but study PDFs and live data need a network connection.'),
  (5, 'How do I contact the team?', 'Send a message with the contact form at the bottom of the page, or join the Telegram community at https://t.me/KP_CA.')
) as v(o, q, a)
where not exists (select 1 from public.faq_items);

insert into public.departments (code, title, library_branch, description, sort_order)
select v.code, v.title, v.branch, v.descr, v.o from (values
  (1, 'EE', 'Electrical Engineering', 'Electrical Engineering', 'Electrical Machines, Power Systems, UEE, Switchgear & UPPCL JE'),
  (2, 'ME', 'Mechanical Engineering', 'Mechanical Engineering', 'Thermodynamics, Fluid Mechanics, Theory of Machines & CAD'),
  (3, 'CE', 'Civil Engineering', 'Civil Engineering', 'Surveying, Concrete Technology, Soil Mechanics & Estimating'),
  (4, 'CS / IT', 'Computer Science & IT', 'Computer Science', 'Data Structures, DBMS, Operating Systems, Networks & Web')
) as v(o, code, title, branch, descr)
where not exists (select 1 from public.departments);
