-- RoofLink security hardening migration
-- Apply after the existing supabase/schema.sql has been run.
-- Client roles receive least-privilege grants; RLS policies scope every row.

begin;

-- Prevent a browser-authenticated user from creating or changing an admin profile.
-- Trusted server-side code using the service_role may provision admins.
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

-- Remove broad/default client grants. RLS policies alone do not remove grants.
revoke all on table public.profiles, public.worker_profiles,
  public.worker_safety_tickets, public.company_profiles, public.jobs,
  public.applications, public.quote_requests, public.messages,
  public.company_subscriptions from anon, authenticated;

grant select, insert on public.profiles to authenticated;
grant update (display_name, home_base, updated_at) on public.profiles to authenticated;

grant select, insert on public.worker_profiles to authenticated;
grant update (flat_roofing, shingling, journeyman_both, years_experience, bio)
  on public.worker_profiles to authenticated;

grant select, insert on public.worker_safety_tickets to authenticated;
grant update (ticket_name, issuer, expires_on) on public.worker_safety_tickets to authenticated;

grant select, insert, update on public.company_profiles to authenticated;
grant select, insert, update, delete on public.jobs to authenticated;
grant select, insert on public.applications to authenticated;
grant update (status) on public.applications to authenticated;
grant select, insert on public.quote_requests to authenticated;
grant update (trade, project_type, location, description) on public.quote_requests to authenticated;
grant select, insert on public.messages to authenticated;
grant update (read_at) on public.messages to authenticated;
grant select on public.company_subscriptions to authenticated;

-- Replace the original policies with explicit authenticated-only policies.
drop policy if exists "profile owner reads own" on public.profiles;
drop policy if exists "profile owner inserts own" on public.profiles;
drop policy if exists "profile owner updates own" on public.profiles;
drop policy if exists "worker manages own profile" on public.worker_profiles;
drop policy if exists "worker manages own tickets" on public.worker_safety_tickets;
drop policy if exists "company manages own profile" on public.company_profiles;
drop policy if exists "signed in users read open jobs" on public.jobs;
drop policy if exists "company creates own jobs" on public.jobs;
drop policy if exists "company updates own jobs" on public.jobs;
drop policy if exists "company deletes own jobs" on public.jobs;
drop policy if exists "worker sees own applications" on public.applications;
drop policy if exists "company sees applications to own jobs" on public.applications;
drop policy if exists "worker submits own application" on public.applications;
drop policy if exists "company updates application status" on public.applications;
drop policy if exists "customer manages own quote requests" on public.quote_requests;
drop policy if exists "participants read messages" on public.messages;
drop policy if exists "sender creates message" on public.messages;
drop policy if exists "recipient marks message read" on public.messages;
drop policy if exists "company reads own subscription" on public.company_subscriptions;

create policy "profile owner reads own" on public.profiles
for select to authenticated using ((select auth.uid()) = id);
create policy "companies read applicant worker identity" on public.profiles
for select to authenticated using (
  role = 'worker' and exists (
    select 1 from public.applications a
    join public.jobs j on j.id = a.job_id
    where a.worker_id = profiles.id and j.company_id = (select auth.uid())
  )
);
create policy "profile owner inserts own" on public.profiles
for insert to authenticated with check ((select auth.uid()) = id and role <> 'admin');
create policy "profile owner updates own" on public.profiles
for update to authenticated using ((select auth.uid()) = id)
with check ((select auth.uid()) = id and role <> 'admin');

create policy "worker reads own profile" on public.worker_profiles
for select to authenticated using (user_id = (select auth.uid()));
create policy "companies read applicants worker profile" on public.worker_profiles
for select to authenticated using (
  exists (
    select 1 from public.applications a
    join public.jobs j on j.id = a.job_id
    where a.worker_id = worker_profiles.user_id and j.company_id = (select auth.uid())
  )
);
create policy "worker inserts own profile" on public.worker_profiles
for insert to authenticated with check (user_id = (select auth.uid()));
create policy "worker updates own profile" on public.worker_profiles
for update to authenticated using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

create policy "worker reads own tickets" on public.worker_safety_tickets
for select to authenticated using (worker_id = (select auth.uid()));
create policy "companies read applicant tickets" on public.worker_safety_tickets
for select to authenticated using (
  verification_status = 'verified' and exists (
    select 1 from public.applications a
    join public.jobs j on j.id = a.job_id
    where a.worker_id = worker_safety_tickets.worker_id and j.company_id = (select auth.uid())
  )
);
create policy "worker inserts own tickets" on public.worker_safety_tickets
for insert to authenticated with check (worker_id = (select auth.uid()));
create policy "worker updates own ticket details" on public.worker_safety_tickets
for update to authenticated using (worker_id = (select auth.uid()))
with check (worker_id = (select auth.uid()));

create policy "company reads own profile" on public.company_profiles
for select to authenticated using (user_id = (select auth.uid()));
create policy "company creates own profile" on public.company_profiles
for insert to authenticated with check (
  user_id = (select auth.uid()) and exists (
    select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'company'
  )
);
create policy "company updates own profile" on public.company_profiles
for update to authenticated using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

create policy "signed in users read open jobs" on public.jobs
for select to authenticated using (status = 'open' or company_id = (select auth.uid()));
create policy "company creates own jobs" on public.jobs
for insert to authenticated with check (
  company_id = (select auth.uid()) and exists (
    select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'company'
  )
);
create policy "company updates own jobs" on public.jobs
for update to authenticated using (company_id = (select auth.uid()))
with check (company_id = (select auth.uid()));
create policy "company deletes own jobs" on public.jobs
for delete to authenticated using (company_id = (select auth.uid()));

create policy "worker sees own applications" on public.applications
for select to authenticated using (worker_id = (select auth.uid()));
create policy "company sees applications to own jobs" on public.applications
for select to authenticated using (
  exists (select 1 from public.jobs j where j.id = job_id and j.company_id = (select auth.uid()))
);
create policy "worker submits own application" on public.applications
for insert to authenticated with check (
  worker_id = (select auth.uid()) and exists (
    select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'worker'
  )
);
create policy "company updates application status" on public.applications
for update to authenticated using (
  exists (select 1 from public.jobs j where j.id = job_id and j.company_id = (select auth.uid()))
) with check (
  exists (select 1 from public.jobs j where j.id = job_id and j.company_id = (select auth.uid()))
);

create policy "customer reads own quote requests" on public.quote_requests
for select to authenticated using (customer_id = (select auth.uid()));
create policy "customer creates own quote requests" on public.quote_requests
for insert to authenticated with check (
  customer_id = (select auth.uid()) and exists (
    select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'customer'
  )
);
create policy "customer updates own quote requests" on public.quote_requests
for update to authenticated using (customer_id = (select auth.uid()))
with check (customer_id = (select auth.uid()));

create policy "participants read messages" on public.messages
for select to authenticated using (
  (select auth.uid()) = sender_id or (select auth.uid()) = recipient_id
);
create policy "sender creates message" on public.messages
for insert to authenticated with check (
  (select auth.uid()) = sender_id and sender_id <> recipient_id
);
create policy "recipient marks message read" on public.messages
for update to authenticated using ((select auth.uid()) = recipient_id)
with check ((select auth.uid()) = recipient_id);

create policy "company reads own subscription" on public.company_subscriptions
for select to authenticated using (company_id = (select auth.uid()));


-- Prevent clients from self-verifying workers, tickets, or companies, and
-- from forging initial application / quote states.
create or replace function public.protect_moderated_fields()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $
begin
  if coalesce(auth.role(), '') <> 'service_role' then
    if tg_table_name = 'worker_profiles' and new.profile_verified is distinct from false then
      raise exception 'Worker verification is managed by RoofLink';
    elsif tg_table_name = 'worker_safety_tickets'
      and new.verification_status not in ('unverified', 'pending') then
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
$;

drop trigger if exists worker_profiles_protect_verification on public.worker_profiles;
create trigger worker_profiles_protect_verification
before insert or update on public.worker_profiles
for each row execute function public.protect_moderated_fields();

drop trigger if exists safety_tickets_protect_verification on public.worker_safety_tickets;
create trigger safety_tickets_protect_verification
before insert or update on public.worker_safety_tickets
for each row execute function public.protect_moderated_fields();

drop trigger if exists company_profiles_protect_verification on public.company_profiles;
create trigger company_profiles_protect_verification
before insert or update on public.company_profiles
for each row execute function public.protect_moderated_fields();

drop trigger if exists applications_protect_initial_status on public.applications;
create trigger applications_protect_initial_status
before insert on public.applications
for each row execute function public.protect_moderated_fields();

drop trigger if exists quote_requests_protect_initial_status on public.quote_requests;
create trigger quote_requests_protect_initial_status
before insert on public.quote_requests
for each row execute function public.protect_moderated_fields();

commit;
