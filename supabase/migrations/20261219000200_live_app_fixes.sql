-- RoofLink live-app fixes (applied Dec 19, 2026). Run after 20261219000100_security_hardening.sql.

-- Jobs carry the company's display name (workers can't read company profiles) and an optional pay note.
alter table public.jobs add column if not exists company_name text;
alter table public.jobs add column if not exists pay text;

-- Roofer Help daily limit (server-only).
create table if not exists public.help_usage (
  user_id uuid not null references auth.users(id) on delete cascade,
  day date not null,
  used integer not null default 0,
  primary key (user_id, day)
);
alter table public.help_usage enable row level security;
revoke all on public.help_usage from anon, authenticated;
grant select, insert, update, delete on public.help_usage to service_role;
create or replace function public.rl_count_help_question(p_user uuid, p_limit integer)
returns integer language plpgsql security definer set search_path = ''
as $$
declare v_day date := (now() at time zone 'America/Edmonton')::date; v_used integer;
begin
  insert into public.help_usage(user_id, day, used) values (p_user, v_day, 1)
  on conflict (user_id, day) do update set used = public.help_usage.used + 1
    where public.help_usage.used < p_limit
  returning used into v_used;
  return v_used;
end $$;
revoke all on function public.rl_count_help_question(uuid, integer) from public, anon, authenticated;
grant execute on function public.rl_count_help_question(uuid, integer) to service_role;

-- Bug fix: PL/pgSQL resolves new.<field> even when an earlier AND is false, so a worker
-- saving their profile crashed on company_profiles' "verified" field. Branch per table.
create or replace function public.prevent_client_verification_changes()
returns trigger language plpgsql set search_path = public
as $$
begin
  if auth.uid() is not null then
    if tg_table_name = 'worker_profiles' then
      if new.profile_verified is distinct from old.profile_verified then
        raise exception 'Worker verification can only be changed by an authorized administrator';
      end if;
    elsif tg_table_name = 'company_profiles' then
      if new.verified is distinct from old.verified then
        raise exception 'Company verification can only be changed by an authorized administrator';
      end if;
    end if;
  end if;
  return new;
end;
$$;
create or replace function public.protect_moderated_fields()
returns trigger language plpgsql security invoker set search_path = ''
as $$
begin
  if coalesce(auth.role(), '') <> 'service_role' and auth.uid() is not null then
    if tg_table_name = 'worker_profiles' then
      if new.profile_verified is distinct from false then raise exception 'Worker verification is managed by RoofLink'; end if;
    elsif tg_table_name = 'worker_safety_tickets' then
      if tg_op = 'INSERT' and new.verification_status not in ('unverified', 'pending') then raise exception 'Safety ticket verification is managed by RoofLink'; end if;
    elsif tg_table_name = 'company_profiles' then
      if new.verified is distinct from false then raise exception 'Company verification is managed by RoofLink'; end if;
    elsif tg_table_name in ('applications', 'quote_requests') then
      if tg_op = 'INSERT' and new.status <> 'submitted' then raise exception 'New requests must start as submitted'; end if;
    end if;
  end if;
  return new;
end;
$$;

-- Bug fix: policies on applications / worker_profiles / profiles / messages referred to each
-- other (infinite recursion). These checks run with owner rights in an unexposed schema.
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;
create or replace function private.is_active_applicant_of_me(p_worker uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.applications a join public.jobs j on j.id = a.job_id
  where a.worker_id = p_worker and j.company_id = (select auth.uid())
    and a.status in ('submitted','reviewing','accepted')) $$;
create or replace function private.owns_job(p_job uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.jobs j where j.id = p_job and j.company_id = (select auth.uid())) $$;
create or replace function private.worker_can_apply(p_job uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (
  select 1 from public.jobs j
  join public.worker_profiles w on w.user_id = (select auth.uid())
  join public.profiles p on p.id = w.user_id and p.role = 'worker'
  where j.id = p_job and j.status = 'open'
    and ((j.trade = 'flat_roofing' and (w.flat_roofing or w.journeyman_both))
      or (j.trade = 'shingling' and (w.shingling or w.journeyman_both)))) $$;
create or replace function private.is_active_pair(p_a uuid, p_b uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.applications a join public.jobs j on j.id = a.job_id
  where ((a.worker_id = p_a and j.company_id = p_b) or (a.worker_id = p_b and j.company_id = p_a))
    and a.status in ('submitted','reviewing','accepted')) $$;
revoke all on all functions in schema private from public, anon;
grant execute on all functions in schema private to authenticated;

drop policy if exists "company sees active applicants worker profiles" on public.worker_profiles;
create policy "company sees active applicants worker profiles" on public.worker_profiles
for select to authenticated using (private.is_active_applicant_of_me(user_id));
drop policy if exists "company reads applicant verified tickets" on public.worker_safety_tickets;
create policy "company reads applicant verified tickets" on public.worker_safety_tickets
for select to authenticated using (verification_status = 'verified' and private.is_active_applicant_of_me(worker_id));
drop policy if exists "companies read applicant worker identity" on public.profiles;
create policy "companies read applicant worker identity" on public.profiles
for select to authenticated using (role = 'worker' and private.is_active_applicant_of_me(id));
drop policy if exists "worker submits eligible applications" on public.applications;
create policy "worker submits eligible applications" on public.applications
for insert to authenticated with check (worker_id = (select auth.uid()) and private.worker_can_apply(job_id));
drop policy if exists "company sees applications to own jobs" on public.applications;
create policy "company sees applications to own jobs" on public.applications
for select to authenticated using (private.owns_job(job_id));
drop policy if exists "company updates application status" on public.applications;
create policy "company updates application status" on public.applications
for update to authenticated using (private.owns_job(job_id)) with check (private.owns_job(job_id));
drop policy if exists "active matched participants read messages" on public.messages;
create policy "active matched participants read messages" on public.messages
for select to authenticated using (
  ((select auth.uid()) = sender_id or (select auth.uid()) = recipient_id)
  and private.is_active_pair(sender_id, recipient_id));
drop policy if exists "active matched sender creates messages" on public.messages;
create policy "active matched sender creates messages" on public.messages
for insert to authenticated with check (
  (select auth.uid()) = sender_id and sender_id <> recipient_id
  and private.is_active_pair(sender_id, recipient_id));
