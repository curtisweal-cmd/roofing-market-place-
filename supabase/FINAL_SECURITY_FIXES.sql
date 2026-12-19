-- RoofLink final security fixes
-- Run AFTER schema.sql, SECURITY_PATCH.sql, and LAUNCH_SECURITY_HARDENING.sql.
-- Idempotent: policies/triggers are dropped before recreation.

-- A company account may register, but it cannot publish or modify jobs until
-- its company profile has been verified by a trusted server/admin process.
drop policy if exists "company creates own jobs" on public.jobs;
create policy "verified company creates own jobs"
on public.jobs for insert
with check (
  auth.uid() = company_id
  and exists (
    select 1
    from public.profiles p
    join public.company_profiles cp on cp.user_id = p.id
    where p.id = auth.uid()
      and p.role = 'company'
      and cp.verified = true
  )
);

drop policy if exists "company updates own jobs" on public.jobs;
create policy "verified company updates own jobs"
on public.jobs for update
using (
  auth.uid() = company_id
  and exists (
    select 1
    from public.profiles p
    join public.company_profiles cp on cp.user_id = p.id
    where p.id = auth.uid()
      and p.role = 'company'
      and cp.verified = true
  )
)
with check (
  auth.uid() = company_id
  and exists (
    select 1
    from public.profiles p
    join public.company_profiles cp on cp.user_id = p.id
    where p.id = auth.uid()
      and p.role = 'company'
      and cp.verified = true
  )
);

-- Workers may remove unverified submissions, but cannot delete a verified
-- credential to conceal or erase an administrator's verification record.
drop policy if exists "worker deletes own tickets" on public.worker_safety_tickets;
create policy "worker deletes own unverified tickets"
on public.worker_safety_tickets for delete
using (
  auth.uid() = worker_id
  and verification_status <> 'verified'
);

create or replace function public.protect_verified_safety_ticket()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  -- Supabase service-role/server operations have auth.uid() = NULL.
  -- Authenticated clients cannot alter or delete verified evidence.
  if auth.uid() is not null and old.verification_status = 'verified' then
    raise exception 'Verified safety tickets can only be changed by an authorized administrator';
  end if;

  if tg_op = 'DELETE' then
    return old;
  end if;

  return new;
end;
$$;

drop trigger if exists protect_verified_safety_ticket on public.worker_safety_tickets;
create trigger protect_verified_safety_ticket
before update or delete on public.worker_safety_tickets
for each row execute function public.protect_verified_safety_ticket();

-- Do not allow a worker to change ticket ownership or verification state
-- through any future client-side UPDATE policy.
create or replace function public.protect_safety_ticket_verification_fields()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if auth.uid() is not null and (
    new.worker_id is distinct from old.worker_id
    or new.verification_status is distinct from old.verification_status
  ) then
    raise exception 'Ticket ownership and verification status are administrator-controlled';
  end if;
  return new;
end;
$$;

drop trigger if exists protect_safety_ticket_verification_fields on public.worker_safety_tickets;
create trigger protect_safety_ticket_verification_fields
before update on public.worker_safety_tickets
for each row execute function public.protect_safety_ticket_verification_fields();

-- NOTE: This migration intentionally does not grant client UPDATE access to
-- safety tickets. Admin verification must use a trusted server-side process.


-- Prevent account owners from creating, deleting, or replacing verification
-- profiles to bypass the administrator-controlled verification workflow.
-- The original schema used FOR ALL policies, which also permitted INSERT
-- with verified=true and DELETE followed by recreation.

drop policy if exists "worker manages own profile" on public.worker_profiles;
drop policy if exists "worker reads own profile" on public.worker_profiles;
drop policy if exists "worker creates own unverified profile" on public.worker_profiles;
drop policy if exists "worker updates own profile" on public.worker_profiles;

create policy "worker reads own profile"
on public.worker_profiles for select
using (auth.uid() = user_id);

create policy "worker creates own unverified profile"
on public.worker_profiles for insert
with check (
  auth.uid() = user_id
  and profile_verified = false
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'worker'
  )
);

create policy "worker updates own profile"
on public.worker_profiles for update
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

-- No client DELETE policy is intentionally created for worker_profiles.
-- Trusted account-administration operations can handle account removal.

drop policy if exists "company manages own profile" on public.company_profiles;
drop policy if exists "company reads own profile" on public.company_profiles;
drop policy if exists "company creates own unverified profile" on public.company_profiles;
drop policy if exists "company updates own profile" on public.company_profiles;

create policy "company reads own profile"
on public.company_profiles for select
using (auth.uid() = user_id);

create policy "company creates own unverified profile"
on public.company_profiles for insert
with check (
  auth.uid() = user_id
  and verified = false
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'company'
  )
);

create policy "company updates own profile"
on public.company_profiles for update
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

-- No client DELETE policy is intentionally created for company_profiles.
-- The existing verification triggers prevent authenticated users from
-- changing profile_verified or verified after insertion. The INSERT checks
-- above prevent setting either flag to true at creation time.


-- The base schema also allowed companies to delete their own jobs.
-- Restrict deletion to verified companies so every client-side job write
-- operation is covered by the company verification gate.
drop policy if exists "company deletes own jobs" on public.jobs;
create policy "verified company deletes own jobs"
on public.jobs for delete
using (
  auth.uid() = company_id
  and exists (
    select 1
    from public.profiles p
    join public.company_profiles cp on cp.user_id = p.id
    where p.id = auth.uid()
      and p.role = 'company'
      and cp.verified = true
  )
);
