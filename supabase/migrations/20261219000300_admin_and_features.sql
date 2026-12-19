-- RoofLink: admin panel, account page, worker withdraw, worker directory, invites,
-- commercial experience, quotes sent to companies, private roof photos (applied Dec 19, 2026).

-- rooflink_admin_and_account
-- RoofLink admins: a separate list, so an admin keeps their normal worker/company account.
create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  added_at timestamptz not null default now()
);
alter table public.admins enable row level security;
revoke all on public.admins from anon, authenticated;
grant select, insert, update, delete on public.admins to service_role;

create or replace function private.is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.admins where user_id = (select auth.uid())) $$;
revoke all on function private.is_admin() from public, anon;
grant execute on function private.is_admin() to authenticated;

create or replace function public.rl_is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select private.is_admin() $$;
revoke all on function public.rl_is_admin() from public, anon;
grant execute on function public.rl_is_admin() to authenticated;

insert into public.admins(user_id) select id from auth.users where email = 'curtisweal@gmail.com' on conflict do nothing;

-- Verification triggers: admins (through the admin functions below) may change verification.
create or replace function public.prevent_client_verification_changes()
returns trigger language plpgsql set search_path = public
as $$
begin
  if auth.uid() is not null and not private.is_admin() then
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

create or replace function public.protect_verified_safety_ticket()
returns trigger language plpgsql set search_path = public
as $$
begin
  if auth.uid() is not null and old.verification_status = 'verified'
     and not private.is_admin()
     and coalesce(current_setting('rooflink.deleting_account', true), '') <> 'on' then
    raise exception 'Verified safety tickets can only be changed by an authorized administrator';
  end if;
  if tg_op = 'DELETE' then return old; end if;
  return new;
end;
$$;

create or replace function public.protect_safety_ticket_verification_fields()
returns trigger language plpgsql set search_path = public
as $$
begin
  if auth.uid() is not null and not private.is_admin() and (
    new.worker_id is distinct from old.worker_id
    or new.verification_status is distinct from old.verification_status
  ) then
    raise exception 'Ticket ownership and verification status are administrator-controlled';
  end if;
  return new;
end;
$$;

-- Admin dashboard data.
create or replace function public.rl_admin_overview()
returns jsonb language plpgsql stable security definer set search_path = ''
as $$
begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  return jsonb_build_object(
    'counts', jsonb_build_object(
      'workers', (select count(*) from public.profiles where role = 'worker'),
      'companies', (select count(*) from public.profiles where role = 'company'),
      'customers', (select count(*) from public.profiles where role = 'customer'),
      'open_jobs', (select count(*) from public.jobs where status = 'open'),
      'applications', (select count(*) from public.applications),
      'quotes', (select count(*) from public.quote_requests)),
    'companies', coalesce((select jsonb_agg(x order by x.verified, x.created_at desc) from (
      select c.user_id, c.legal_name, c.service_area, c.verified, p.display_name, u.email, p.created_at,
        (select count(*) from public.jobs j where j.company_id = c.user_id) as jobs
      from public.company_profiles c join public.profiles p on p.id = c.user_id join auth.users u on u.id = c.user_id) x), '[]'::jsonb),
    'workers', coalesce((select jsonb_agg(x order by x.verified, x.created_at desc) from (
      select w.user_id, p.display_name, p.home_base, u.email, p.created_at, w.flat_roofing, w.shingling, w.journeyman_both,
        w.years_experience, w.profile_verified as verified
      from public.worker_profiles w join public.profiles p on p.id = w.user_id join auth.users u on u.id = w.user_id) x), '[]'::jsonb),
    'tickets', coalesce((select jsonb_agg(x order by (x.verification_status = 'verified'), x.created_at desc) from (
      select t.id, t.worker_id, p.display_name as worker_name, t.ticket_name, t.issuer, t.expires_on, t.verification_status, t.created_at
      from public.worker_safety_tickets t join public.profiles p on p.id = t.worker_id) x), '[]'::jsonb),
    'quotes', coalesce((select jsonb_agg(x order by x.created_at desc) from (
      select q.id, q.trade, q.project_type, q.location, q.description, q.status, q.created_at, p.display_name, u.email
      from public.quote_requests q join public.profiles p on p.id = q.customer_id join auth.users u on u.id = q.customer_id
      limit 200) x), '[]'::jsonb)
  );
end $$;

create or replace function public.rl_admin_set_company_verified(p_user uuid, p_verified boolean)
returns void language plpgsql security definer set search_path = ''
as $$ begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  update public.company_profiles set verified = p_verified where user_id = p_user;
end $$;

create or replace function public.rl_admin_set_worker_verified(p_user uuid, p_verified boolean)
returns void language plpgsql security definer set search_path = ''
as $$ begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  update public.worker_profiles set profile_verified = p_verified where user_id = p_user;
end $$;

create or replace function public.rl_admin_set_ticket_status(p_id uuid, p_status text)
returns void language plpgsql security definer set search_path = ''
as $$ begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  if p_status not in ('unverified','pending','verified','rejected') then raise exception 'Unknown status'; end if;
  update public.worker_safety_tickets set verification_status = p_status where id = p_id;
end $$;

create or replace function public.rl_admin_set_quote_status(p_id uuid, p_status text)
returns void language plpgsql security definer set search_path = ''
as $$ begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  if p_status not in ('submitted','contacted','matched','closed') then raise exception 'Unknown status'; end if;
  update public.quote_requests set status = p_status where id = p_id;
end $$;

-- Anyone can delete their own account (and everything that belongs to it).
create or replace function public.rl_delete_my_account()
returns void language plpgsql security definer set search_path = ''
as $$ begin
  if auth.uid() is null then raise exception 'Not signed in'; end if;
  perform set_config('rooflink.deleting_account', 'on', true);
  delete from auth.users where id = auth.uid();
end $$;

revoke all on function public.rl_admin_overview(), public.rl_admin_set_company_verified(uuid, boolean),
  public.rl_admin_set_worker_verified(uuid, boolean), public.rl_admin_set_ticket_status(uuid, text),
  public.rl_admin_set_quote_status(uuid, text), public.rl_delete_my_account() from public, anon;
grant execute on function public.rl_admin_overview(), public.rl_admin_set_company_verified(uuid, boolean),
  public.rl_admin_set_worker_verified(uuid, boolean), public.rl_admin_set_ticket_status(uuid, text),
  public.rl_admin_set_quote_status(uuid, text), public.rl_delete_my_account() to authenticated;

-- rooflink_worker_withdraw
-- Workers can withdraw their own application (and only set it to withdrawn).
drop policy if exists "worker withdraws own application" on public.applications;
create policy "worker withdraws own application" on public.applications
for update to authenticated using (worker_id = (select auth.uid()))
with check (worker_id = (select auth.uid()) and status = 'withdrawn');

-- rooflink_full_features
-- 1. Commercial experience + opt-in to the worker directory
alter table public.worker_profiles add column if not exists commercial_experience boolean not null default false;
alter table public.worker_profiles add column if not exists open_to_work boolean not null default false;
grant update (commercial_experience, open_to_work) on public.worker_profiles to authenticated;

create or replace function private.worker_can_apply(p_job uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (
  select 1 from public.jobs j
  join public.worker_profiles w on w.user_id = (select auth.uid())
  join public.profiles p on p.id = w.user_id and p.role = 'worker'
  where j.id = p_job and j.status = 'open'
    and ((j.trade = 'flat_roofing' and (w.flat_roofing or w.journeyman_both))
      or (j.trade = 'shingling' and (w.shingling or w.journeyman_both)))
    and (not j.commercial_experience_required or w.commercial_experience)) $$;

create or replace function private.is_verified_company()
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.company_profiles c join public.profiles p on p.id = c.user_id
  where c.user_id = (select auth.uid()) and c.verified and p.role = 'company') $$;
grant execute on function private.is_verified_company() to authenticated;

-- 2. Worker directory for verified companies + invites
create or replace function public.rl_find_workers(p_trade text default null, p_min_years numeric default 0, p_commercial boolean default false)
returns jsonb language plpgsql stable security definer set search_path = ''
as $$
begin
  if not private.is_verified_company() then raise exception 'Only verified companies can search workers'; end if;
  return coalesce((select jsonb_agg(x order by x.verified desc, x.years_experience desc) from (
    select w.user_id, p.display_name, p.home_base, w.flat_roofing, w.shingling, w.journeyman_both,
      w.years_experience, w.commercial_experience, w.profile_verified as verified, w.bio,
      coalesce((select jsonb_agg(t.ticket_name) from public.worker_safety_tickets t
        where t.worker_id = w.user_id and t.verification_status = 'verified'), '[]'::jsonb) as tickets
    from public.worker_profiles w join public.profiles p on p.id = w.user_id
    where w.open_to_work
      and (p_trade is null or (p_trade = 'flat_roofing' and (w.flat_roofing or w.journeyman_both))
                           or (p_trade = 'shingling' and (w.shingling or w.journeyman_both)))
      and w.years_experience >= coalesce(p_min_years, 0)
      and (not coalesce(p_commercial, false) or w.commercial_experience)
    limit 200) x), '[]'::jsonb);
end $$;
revoke all on function public.rl_find_workers(text, numeric, boolean) from public, anon;
grant execute on function public.rl_find_workers(text, numeric, boolean) to authenticated;

create table if not exists public.job_invites (
  id uuid primary key default gen_random_uuid(),
  job_id uuid not null references public.jobs(id) on delete cascade,
  worker_id uuid not null references public.profiles(id) on delete cascade,
  note text,
  created_at timestamptz not null default now(),
  unique (job_id, worker_id)
);
alter table public.job_invites enable row level security;
revoke all on public.job_invites from anon, authenticated;
grant select, insert, delete on public.job_invites to authenticated;
create policy "worker sees own invites" on public.job_invites for select to authenticated using (worker_id = (select auth.uid()));
create policy "company sees own invites" on public.job_invites for select to authenticated using (private.owns_job(job_id));
create policy "verified company invites open-to-work workers" on public.job_invites for insert to authenticated
with check (private.owns_job(job_id) and private.is_verified_company()
  and exists (select 1 from public.worker_profiles w where w.user_id = worker_id and w.open_to_work));
create policy "worker dismisses invite" on public.job_invites for delete to authenticated using (worker_id = (select auth.uid()));
create policy "company cancels invite" on public.job_invites for delete to authenticated using (private.owns_job(job_id));

-- Worker invited to a job can see that job even after it stops being open? Only open jobs stay visible (unchanged).

-- 3. Quotes sent to companies, companies respond
alter table public.company_profiles add column if not exists contact_phone text;
alter table public.company_profiles add column if not exists contact_email text;
grant update (contact_phone, contact_email) on public.company_profiles to authenticated;

create table if not exists public.quote_assignments (
  id uuid primary key default gen_random_uuid(),
  quote_id uuid not null references public.quote_requests(id) on delete cascade,
  company_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'sent' check (status in ('sent','responded','declined')),
  estimate text,
  message text,
  created_at timestamptz not null default now(),
  responded_at timestamptz,
  unique (quote_id, company_id)
);
alter table public.quote_assignments enable row level security;
revoke all on public.quote_assignments from anon, authenticated;
grant select on public.quote_assignments to authenticated;
grant update (status, estimate, message, responded_at) on public.quote_assignments to authenticated;

create or replace function private.owns_quote(p_quote uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.quote_requests q where q.id = p_quote and q.customer_id = (select auth.uid())) $$;
create or replace function private.quote_sent_to_me(p_quote uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.quote_assignments a where a.quote_id = p_quote and a.company_id = (select auth.uid())) $$;
grant execute on all functions in schema private to authenticated;

create policy "company sees quotes sent to it" on public.quote_assignments for select to authenticated using (company_id = (select auth.uid()));
create policy "customer sees replies to own quotes" on public.quote_assignments for select to authenticated using (private.owns_quote(quote_id));
create policy "company replies to its quotes" on public.quote_assignments for update to authenticated
using (company_id = (select auth.uid())) with check (company_id = (select auth.uid()) and status in ('responded','declined'));

create policy "company reads quote requests sent to it" on public.quote_requests for select to authenticated
using (private.quote_sent_to_me(id));

-- Customers see the company name/contact on replies; companies see the customer's name/email on quotes sent to them.
create or replace function public.rl_quote_replies(p_quote uuid)
returns jsonb language plpgsql stable security definer set search_path = ''
as $$ begin
  if not private.owns_quote(p_quote) then raise exception 'Not your request'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('company', c.legal_name, 'phone', c.contact_phone, 'email', c.contact_email,
      'status', a.status, 'estimate', a.estimate, 'message', a.message, 'responded_at', a.responded_at) order by a.responded_at nulls last)
    from public.quote_assignments a join public.company_profiles c on c.user_id = a.company_id where a.quote_id = p_quote), '[]'::jsonb);
end $$;
create or replace function public.rl_my_quote_leads()
returns jsonb language plpgsql stable security definer set search_path = ''
as $$ begin
  return coalesce((select jsonb_agg(jsonb_build_object('assignment_id', a.id, 'quote_id', q.id, 'status', a.status, 'estimate', a.estimate,
      'message', a.message, 'trade', q.trade, 'project_type', q.project_type, 'location', q.location, 'description', q.description,
      'customer', p.display_name, 'customer_email', u.email, 'created_at', q.created_at) order by a.created_at desc)
    from public.quote_assignments a join public.quote_requests q on q.id = a.quote_id
    join public.profiles p on p.id = q.customer_id join auth.users u on u.id = q.customer_id
    where a.company_id = (select auth.uid())), '[]'::jsonb);
end $$;

create or replace function public.rl_admin_send_quote(p_quote uuid, p_company uuid)
returns void language plpgsql security definer set search_path = ''
as $$ begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  if not exists (select 1 from public.company_profiles where user_id = p_company and verified) then raise exception 'Company is not verified'; end if;
  insert into public.quote_assignments(quote_id, company_id) values (p_quote, p_company) on conflict do nothing;
  update public.quote_requests set status = 'sent to companies' where id = p_quote and status = 'submitted';
end $$;

revoke all on function public.rl_quote_replies(uuid), public.rl_my_quote_leads(), public.rl_admin_send_quote(uuid, uuid) from public, anon;
grant execute on function public.rl_quote_replies(uuid), public.rl_my_quote_leads(), public.rl_admin_send_quote(uuid, uuid) to authenticated;

-- Admin overview: include verified companies and which companies each quote went to
create or replace function public.rl_admin_set_quote_status(p_id uuid, p_status text)
returns void language plpgsql security definer set search_path = ''
as $$ begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  if p_status not in ('submitted','sent to companies','contacted','matched','closed') then raise exception 'Unknown status'; end if;
  update public.quote_requests set status = p_status where id = p_id;
end $$;

-- 4. Private roof photos for quote requests
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('roof-photos', 'roof-photos', false, 8388608, array['image/jpeg','image/png','image/webp','image/heic'])
on conflict (id) do nothing;

create or replace function private.can_see_quote_folder(p_name text)
returns boolean language sql stable security definer set search_path = ''
as $$ select
  (storage.foldername(p_name))[1] = (select auth.uid())::text
  or private.is_admin()
  or exists (select 1 from public.quote_assignments a
     where a.quote_id::text = (storage.foldername(p_name))[2] and a.company_id = (select auth.uid())) $$;
grant execute on function private.can_see_quote_folder(text) to authenticated;

create policy "customers upload own roof photos" on storage.objects for insert to authenticated
with check (bucket_id = 'roof-photos' and (storage.foldername(name))[1] = (select auth.uid())::text
  and private.owns_quote(((storage.foldername(name))[2])::uuid));
create policy "roof photos visible to owner, assigned companies, admin" on storage.objects for select to authenticated
using (bucket_id = 'roof-photos' and private.can_see_quote_folder(name));
create policy "customers delete own roof photos" on storage.objects for delete to authenticated
using (bucket_id = 'roof-photos' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- rooflink_leads_and_admin_quotes
create or replace function public.rl_my_quote_leads()
returns jsonb language plpgsql stable security definer set search_path = ''
as $$ begin
  return coalesce((select jsonb_agg(jsonb_build_object('assignment_id', a.id, 'quote_id', q.id, 'customer_id', q.customer_id, 'status', a.status, 'estimate', a.estimate,
      'message', a.message, 'trade', q.trade, 'project_type', q.project_type, 'location', q.location, 'description', q.description,
      'customer', p.display_name, 'customer_email', u.email, 'created_at', q.created_at) order by a.created_at desc)
    from public.quote_assignments a join public.quote_requests q on q.id = a.quote_id
    join public.profiles p on p.id = q.customer_id join auth.users u on u.id = q.customer_id
    where a.company_id = (select auth.uid())), '[]'::jsonb);
end $$;

create or replace function public.rl_admin_overview()
returns jsonb language plpgsql stable security definer set search_path = ''
as $$
begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  return jsonb_build_object(
    'counts', jsonb_build_object(
      'workers', (select count(*) from public.profiles where role = 'worker'),
      'companies', (select count(*) from public.profiles where role = 'company'),
      'customers', (select count(*) from public.profiles where role = 'customer'),
      'open_jobs', (select count(*) from public.jobs where status = 'open'),
      'applications', (select count(*) from public.applications),
      'quotes', (select count(*) from public.quote_requests)),
    'companies', coalesce((select jsonb_agg(x order by x.verified, x.created_at desc) from (
      select c.user_id, c.legal_name, c.service_area, c.verified, c.contact_phone, c.contact_email, p.display_name, u.email, p.created_at,
        (select count(*) from public.jobs j where j.company_id = c.user_id) as jobs
      from public.company_profiles c join public.profiles p on p.id = c.user_id join auth.users u on u.id = c.user_id) x), '[]'::jsonb),
    'workers', coalesce((select jsonb_agg(x order by x.verified, x.created_at desc) from (
      select w.user_id, p.display_name, p.home_base, u.email, p.created_at, w.flat_roofing, w.shingling, w.journeyman_both,
        w.years_experience, w.commercial_experience, w.open_to_work, w.profile_verified as verified
      from public.worker_profiles w join public.profiles p on p.id = w.user_id join auth.users u on u.id = w.user_id) x), '[]'::jsonb),
    'tickets', coalesce((select jsonb_agg(x order by (x.verification_status = 'verified'), x.created_at desc) from (
      select t.id, t.worker_id, p.display_name as worker_name, t.ticket_name, t.issuer, t.expires_on, t.verification_status, t.created_at
      from public.worker_safety_tickets t join public.profiles p on p.id = t.worker_id) x), '[]'::jsonb),
    'quotes', coalesce((select jsonb_agg(x order by x.created_at desc) from (
      select q.id, q.customer_id, q.trade, q.project_type, q.location, q.description, q.status, q.created_at, p.display_name, u.email,
        coalesce((select jsonb_agg(jsonb_build_object('company_id', a.company_id, 'status', a.status)) from public.quote_assignments a where a.quote_id = q.id), '[]'::jsonb) as sent_to
      from public.quote_requests q join public.profiles p on p.id = q.customer_id join auth.users u on u.id = q.customer_id
      limit 200) x), '[]'::jsonb)
  );
end $$;

-- rooflink_admin_mfa_reset (Dec 19, 2026)
create or replace function public.rl_admin_reset_mfa(p_user uuid)
returns integer language plpgsql security definer set search_path = ''
as $$
declare n integer;
begin
  if not private.is_admin() then raise exception 'Admins only'; end if;
  delete from auth.mfa_factors where user_id = p_user;
  get diagnostics n = row_count;
  return n;
end $$;
revoke all on function public.rl_admin_reset_mfa(uuid) from public, anon;
grant execute on function public.rl_admin_reset_mfa(uuid) to authenticated;
