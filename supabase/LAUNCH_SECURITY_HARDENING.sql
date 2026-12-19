-- RoofLink launch security hardening
-- Run AFTER schema.sql and SECURITY_PATCH.sql in the Supabase SQL Editor.
-- Safe to re-run: every policy and trigger created here is dropped first.

-- Prevent users from self-verifying worker or company accounts.
-- Trusted server/admin operations (where auth.uid() is null) may still update these flags.
create or replace function public.prevent_client_verification_changes()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if auth.uid() is not null then
    if tg_table_name = 'worker_profiles'
       and new.profile_verified is distinct from old.profile_verified then
      raise exception 'Worker verification can only be changed by an authorized administrator';
    end if;
    if tg_table_name = 'company_profiles'
       and new.verified is distinct from old.verified then
      raise exception 'Company verification can only be changed by an authorized administrator';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists protect_worker_profile_verification on public.worker_profiles;
create trigger protect_worker_profile_verification
before update on public.worker_profiles
for each row execute function public.prevent_client_verification_changes();

drop trigger if exists protect_company_profile_verification on public.company_profiles;
create trigger protect_company_profile_verification
before update on public.company_profiles
for each row execute function public.prevent_client_verification_changes();

-- Companies may see applicant worker profile data only while the application
-- is active. Customers never receive worker-profile access.
drop policy if exists "company sees applicants worker profiles" on public.worker_profiles;
drop policy if exists "company sees active applicants worker profiles" on public.worker_profiles;
create policy "company sees active applicants worker profiles"
on public.worker_profiles for select
using (
  exists (
    select 1
    from public.applications a
    join public.jobs j on j.id = a.job_id
    where a.worker_id = worker_profiles.user_id
      and j.company_id = auth.uid()
      and a.status in ('submitted','reviewing','accepted')
  )
);

-- Only a real company account can create a job. Commercial experience
-- requirements are valid only for commercial projects (also enforced by table check).
drop policy if exists "company creates own jobs" on public.jobs;
create policy "company creates own jobs"
on public.jobs for insert
with check (
  auth.uid() = company_id
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'company'
  )
);

-- Workers can apply only as worker accounts, to open jobs, and only to a
-- trade they have selected on their private worker profile.
drop policy if exists "worker submits own application" on public.applications;
drop policy if exists "worker submits eligible applications" on public.applications;
create policy "worker submits eligible applications"
on public.applications for insert
with check (
  auth.uid() = worker_id
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'worker'
  )
  and exists (
    select 1
    from public.jobs j
    join public.worker_profiles w on w.user_id = auth.uid()
    where j.id = job_id
      and j.status = 'open'
      and (
        (j.trade = 'flat_roofing' and (w.flat_roofing or w.journeyman_both))
        or
        (j.trade = 'shingling' and (w.shingling or w.journeyman_both))
      )
  )
);

-- Quote requests remain private to their customer until an explicit
-- company-assignment workflow is implemented.
drop policy if exists "customer manages own quote requests" on public.quote_requests;
drop policy if exists "customer reads own quote requests" on public.quote_requests;
drop policy if exists "customer creates own quote requests" on public.quote_requests;
create policy "customer reads own quote requests"
on public.quote_requests for select
using (
  auth.uid() = customer_id
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'customer'
  )
);
create policy "customer creates own quote requests"
on public.quote_requests for insert
with check (
  auth.uid() = customer_id
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'customer'
  )
);

-- Messages are restricted to worker/company pairs with an active application.
-- A declined or withdrawn application no longer grants inbox access.
drop policy if exists "matched participants read messages" on public.messages;
drop policy if exists "matched sender creates messages" on public.messages;
drop policy if exists "active matched participants read messages" on public.messages;
drop policy if exists "active matched sender creates messages" on public.messages;
create policy "active matched participants read messages"
on public.messages for select
using (
  (auth.uid() = sender_id or auth.uid() = recipient_id)
  and exists (
    select 1
    from public.applications a
    join public.jobs j on j.id = a.job_id
    where (
      (a.worker_id = messages.sender_id and j.company_id = messages.recipient_id)
      or
      (a.worker_id = messages.recipient_id and j.company_id = messages.sender_id)
    )
    and a.status in ('submitted','reviewing','accepted')
  )
);

create policy "active matched sender creates messages"
on public.messages for insert
with check (
  auth.uid() = sender_id
  and sender_id <> recipient_id
  and exists (
    select 1 from public.profiles p
    where p.id = sender_id and p.role in ('worker','company')
  )
  and exists (
    select 1
    from public.applications a
    join public.jobs j on j.id = a.job_id
    where (
      (a.worker_id = sender_id and j.company_id = recipient_id)
      or
      (a.worker_id = recipient_id and j.company_id = sender_id)
    )
    and a.status in ('submitted','reviewing','accepted')
  )
);

-- No broad profile SELECT policy is created. Customers cannot browse worker
-- profiles, and company access remains limited to eligible applicants.
-- Do not add a public SELECT policy to public.profiles.
