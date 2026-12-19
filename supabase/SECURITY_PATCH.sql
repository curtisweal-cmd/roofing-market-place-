-- RoofLink security and onboarding patch
-- Run after supabase/schema.sql in the Supabase SQL Editor.
-- Creates profile rows automatically when a user signs up through Supabase Auth.

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  chosen_role public.account_role;
  display text;
begin
  chosen_role := case
    when new.raw_user_meta_data ->> 'role' in ('worker','company','customer')
      then (new.raw_user_meta_data ->> 'role')::public.account_role
    else 'worker'::public.account_role
  end;
  display := nullif(trim(new.raw_user_meta_data ->> 'display_name'), '');

  insert into public.profiles (id, role, display_name)
  values (new.id, chosen_role, display);

  if chosen_role = 'worker' then
    insert into public.worker_profiles (user_id) values (new.id);
  elsif chosen_role = 'company' then
    insert into public.company_profiles (user_id, legal_name)
    values (new.id, coalesce(display, 'Company pending setup'));
  end if;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

-- Workers remain private from customers. A company can see a worker profile
-- only after that worker applies to one of the company's jobs.
drop policy if exists "company sees applicants worker profiles" on public.worker_profiles;
create policy "company sees applicants worker profiles"
on public.worker_profiles for select
using (
  exists (
    select 1
    from public.applications a
    join public.jobs j on j.id = a.job_id
    where a.worker_id = worker_profiles.user_id
      and j.company_id = auth.uid()
  )
);

-- Replace overly broad message rules: only matched worker/company pairs
-- (an application exists) can start or read a conversation.
drop policy if exists "participants read messages" on public.messages;
drop policy if exists "sender creates message" on public.messages;
drop policy if exists "recipient marks message read" on public.messages;

create policy "matched participants read messages"
on public.messages for select
using (
  (auth.uid() = sender_id or auth.uid() = recipient_id)
  and exists (
    select 1
    from public.applications a
    join public.jobs j on j.id = a.job_id
    where (a.worker_id = messages.sender_id and j.company_id = messages.recipient_id)
       or (a.worker_id = messages.recipient_id and j.company_id = messages.sender_id)
  )
);

create policy "matched sender creates messages"
on public.messages for insert
with check (
  auth.uid() = sender_id
  and sender_id <> recipient_id
  and exists (
    select 1
    from public.applications a
    join public.jobs j on j.id = a.job_id
    where (a.worker_id = sender_id and j.company_id = recipient_id)
       or (a.worker_id = recipient_id and j.company_id = sender_id)
  )
);

-- No client-side message edits. Add a narrowly scoped read-receipt function
-- later if the UI needs read receipts; this avoids allowing body rewrites.

-- Launch hardening: prevent users from changing privileged account state.
-- Authenticated users cannot promote themselves or change their account role.
create or replace function public.prevent_profile_role_change()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if auth.uid() is not null and new.role is distinct from old.role then
    raise exception 'Account roles cannot be changed by the account owner';
  end if;
  return new;
end;
$$;

drop trigger if exists protect_profile_role on public.profiles;
create trigger protect_profile_role
before update on public.profiles
for each row execute function public.prevent_profile_role_change();

-- A worker must never be able to self-verify a safety ticket.
-- Verification is reserved for a trusted server/admin process.
drop policy if exists "worker manages own tickets" on public.worker_safety_tickets;
drop policy if exists "worker reads own tickets" on public.worker_safety_tickets;
drop policy if exists "worker submits unverified tickets" on public.worker_safety_tickets;
drop policy if exists "worker deletes own tickets" on public.worker_safety_tickets;
drop policy if exists "company reads applicant verified tickets" on public.worker_safety_tickets;

create policy "worker reads own tickets"
on public.worker_safety_tickets for select
using (auth.uid() = worker_id);

create policy "worker submits unverified tickets"
on public.worker_safety_tickets for insert
with check (
  auth.uid() = worker_id
  and verification_status = 'unverified'
);

create policy "worker deletes own tickets"
on public.worker_safety_tickets for delete
using (auth.uid() = worker_id);

-- Companies may see verified safety-ticket records only for workers who
-- applied to one of their jobs. Customers receive no ticket access.
create policy "company reads applicant verified tickets"
on public.worker_safety_tickets for select
using (
  verification_status = 'verified'
  and exists (
    select 1
    from public.applications a
    join public.jobs j on j.id = a.job_id
    where a.worker_id = worker_safety_tickets.worker_id
      and j.company_id = auth.uid()
  )
);

-- Keep application ownership fixed after submission; companies may update
-- application status, but cannot transfer an application to another worker/job.
create or replace function public.prevent_application_reassignment()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if auth.uid() is not null
     and (new.worker_id is distinct from old.worker_id
       or new.job_id is distinct from old.job_id) then
    raise exception 'Application worker and job cannot be changed';
  end if;
  return new;
end;
$$;

drop trigger if exists protect_application_identity on public.applications;
create trigger protect_application_identity
before update on public.applications
for each row execute function public.prevent_application_reassignment();
