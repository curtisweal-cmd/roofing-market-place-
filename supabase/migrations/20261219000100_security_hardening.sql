-- RoofLink security hardening migration (corrected)
-- Apply after schema.sql, SECURITY_PATCH.sql, LAUNCH_SECURITY_HARDENING.sql and FINAL_SECURITY_FIXES.sql.
-- Keeps the stricter rules from those files; adds least-privilege grants,
-- admin-role protection and moderated-field protection.
-- (The earlier draft of this file re-created looser policies, which would have
-- overridden the hardened ones, and had a broken $ quote. Both are fixed here.)

-- Prevent a browser-authenticated user from creating or changing an admin profile.
create or replace function public.prevent_client_admin_role()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if new.role = 'admin' and coalesce(auth.role(), '') <> 'service_role' then
    raise exception 'Administrator accounts must be provisioned server-side';
  end if;
  return new;
end;
$$;

drop trigger if exists profiles_prevent_client_admin on public.profiles;
create trigger profiles_prevent_client_admin
before insert or update of role on public.profiles
for each row execute function public.prevent_client_admin_role();

-- Least-privilege grants: signed-out visitors get nothing; signed-in users get
-- only the columns the app needs. Row security still decides which rows.
revoke all on table public.profiles, public.worker_profiles,
  public.worker_safety_tickets, public.company_profiles, public.jobs,
  public.applications, public.quote_requests, public.messages,
  public.company_subscriptions from anon, authenticated;

grant select, insert on public.profiles to authenticated;
grant update (display_name, home_base, updated_at) on public.profiles to authenticated;
grant select, insert on public.worker_profiles to authenticated;
grant update (flat_roofing, shingling, journeyman_both, years_experience, bio)
  on public.worker_profiles to authenticated;
grant select, insert, delete on public.worker_safety_tickets to authenticated;
grant update (ticket_name, issuer, expires_on) on public.worker_safety_tickets to authenticated;
grant select, insert on public.company_profiles to authenticated;
grant update (legal_name, service_area) on public.company_profiles to authenticated;
grant select, insert, update, delete on public.jobs to authenticated;
grant select, insert on public.applications to authenticated;
grant update (status) on public.applications to authenticated;
grant select, insert on public.quote_requests to authenticated;
grant update (trade, project_type, location, description) on public.quote_requests to authenticated;
grant select, insert on public.messages to authenticated;
grant update (read_at) on public.messages to authenticated;
grant select on public.company_subscriptions to authenticated;

-- Profiles: owners can never make themselves admin.
drop policy if exists "profile owner inserts own" on public.profiles;
drop policy if exists "profile owner updates own" on public.profiles;
create policy "profile owner inserts own" on public.profiles
for insert to authenticated with check ((select auth.uid()) = id and role <> 'admin');
create policy "profile owner updates own" on public.profiles
for update to authenticated using ((select auth.uid()) = id)
with check ((select auth.uid()) = id and role <> 'admin');

-- A company can see the name of a worker only while that worker has an active
-- application to one of its jobs.
drop policy if exists "companies read applicant worker identity" on public.profiles;
create policy "companies read applicant worker identity" on public.profiles
for select to authenticated using (
  role = 'worker' and exists (
    select 1 from public.applications a
    join public.jobs j on j.id = a.job_id
    where a.worker_id = profiles.id
      and j.company_id = (select auth.uid())
      and a.status in ('submitted','reviewing','accepted')
  )
);

-- Customers can edit the details of their own quote requests.
drop policy if exists "customer updates own quote requests" on public.quote_requests;
create policy "customer updates own quote requests" on public.quote_requests
for update to authenticated using (customer_id = (select auth.uid()))
with check (customer_id = (select auth.uid()));

-- Recipients can mark a message read (only read_at is updatable, see grants).
drop policy if exists "recipient marks message read" on public.messages;
create policy "recipient marks message read" on public.messages
for update to authenticated using ((select auth.uid()) = recipient_id)
with check ((select auth.uid()) = recipient_id);

-- Prevent clients from self-verifying workers, tickets or companies, and from
-- forging the starting state of applications and quote requests.
create or replace function public.protect_moderated_fields()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if coalesce(auth.role(), '') <> 'service_role' and auth.uid() is not null then
    if tg_table_name = 'worker_profiles' and new.profile_verified is distinct from false then
      raise exception 'Worker verification is managed by RoofLink';
    elsif tg_table_name = 'worker_safety_tickets'
      and tg_op = 'INSERT' and new.verification_status not in ('unverified', 'pending') then
      raise exception 'Safety ticket verification is managed by RoofLink';
    elsif tg_table_name = 'company_profiles' and new.verified is distinct from false then
      raise exception 'Company verification is managed by RoofLink';
    elsif tg_table_name = 'applications' and tg_op = 'INSERT'
      and new.status <> 'submitted' then
      raise exception 'Applications must start as submitted';
    elsif tg_table_name = 'quote_requests' and tg_op = 'INSERT'
      and new.status <> 'submitted' then
      raise exception 'Quote requests must start as submitted';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists worker_profiles_protect_verification on public.worker_profiles;
create trigger worker_profiles_protect_verification
before insert on public.worker_profiles
for each row execute function public.protect_moderated_fields();

drop trigger if exists safety_tickets_protect_verification on public.worker_safety_tickets;
create trigger safety_tickets_protect_verification
before insert on public.worker_safety_tickets
for each row execute function public.protect_moderated_fields();

drop trigger if exists company_profiles_protect_verification on public.company_profiles;
create trigger company_profiles_protect_verification
before insert on public.company_profiles
for each row execute function public.protect_moderated_fields();

drop trigger if exists applications_protect_initial_status on public.applications;
create trigger applications_protect_initial_status
before insert on public.applications
for each row execute function public.protect_moderated_fields();

drop trigger if exists quote_requests_protect_initial_status on public.quote_requests;
create trigger quote_requests_protect_initial_status
before insert on public.quote_requests
for each row execute function public.protect_moderated_fields();

-- The sign-up trigger function must not be callable through the API.
revoke execute on function public.handle_new_user() from public, anon, authenticated;
