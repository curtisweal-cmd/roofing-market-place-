-- RoofLink / roofing-market-place-
-- Run in Supabase SQL Editor after creating a Supabase project.
create extension if not exists pgcrypto;

create type public.account_role as enum ('worker','company','customer','admin');
create type public.roofing_trade as enum ('flat_roofing','shingling');
create type public.project_type as enum ('residential','commercial');
create type public.job_status as enum ('draft','open','paused','filled','closed');
create type public.application_status as enum ('submitted','reviewing','accepted','declined','withdrawn');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role public.account_role not null,
  display_name text,
  home_base text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.worker_profiles (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  flat_roofing boolean not null default false,
  shingling boolean not null default false,
  journeyman_both boolean not null default false,
  years_experience numeric(4,1) not null default 0 check (years_experience >= 0),
  bio text,
  profile_verified boolean not null default false
);

create table public.worker_safety_tickets (
  id uuid primary key default gen_random_uuid(),
  worker_id uuid not null references public.profiles(id) on delete cascade,
  ticket_name text not null,
  issuer text,
  expires_on date,
  verification_status text not null default 'unverified'
    check (verification_status in ('unverified','pending','verified','rejected')),
  created_at timestamptz not null default now()
);

create table public.company_profiles (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  legal_name text not null,
  service_area text,
  verified boolean not null default false
);

create table public.jobs (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.profiles(id) on delete cascade,
  title text not null,
  trade public.roofing_trade not null,
  project_type public.project_type not null,
  location text not null,
  work_type text,
  experience_min_years numeric(4,1),
  commercial_experience_required boolean not null default false,
  safety_tickets_required text[] not null default '{}',
  description text,
  status public.job_status not null default 'draft',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (not commercial_experience_required or project_type = 'commercial')
);

create table public.applications (
  id uuid primary key default gen_random_uuid(),
  job_id uuid not null references public.jobs(id) on delete cascade,
  worker_id uuid not null references public.profiles(id) on delete cascade,
  status public.application_status not null default 'submitted',
  cover_note text,
  created_at timestamptz not null default now(),
  unique(job_id, worker_id)
);

create table public.quote_requests (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.profiles(id) on delete cascade,
  trade public.roofing_trade not null,
  project_type public.project_type not null,
  location text not null,
  description text not null,
  status text not null default 'submitted',
  created_at timestamptz not null default now()
);

create table public.messages (
  id uuid primary key default gen_random_uuid(),
  conversation_key text not null,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  body text not null,
  created_at timestamptz not null default now(),
  read_at timestamptz
);

create table public.company_subscriptions (
  company_id uuid primary key references public.profiles(id) on delete cascade,
  stripe_customer_id text unique,
  stripe_subscription_id text unique,
  stripe_price_id text,
  status text not null default 'inactive',
  current_period_end timestamptz,
  updated_at timestamptz not null default now()
);

create index jobs_status_trade_idx on public.jobs(status, trade, project_type);
create index jobs_company_idx on public.jobs(company_id);
create index applications_worker_idx on public.applications(worker_id, created_at desc);
create index messages_conversation_idx on public.messages(conversation_key, created_at);

alter table public.profiles enable row level security;
alter table public.worker_profiles enable row level security;
alter table public.worker_safety_tickets enable row level security;
alter table public.company_profiles enable row level security;
alter table public.jobs enable row level security;
alter table public.applications enable row level security;
alter table public.quote_requests enable row level security;
alter table public.messages enable row level security;
alter table public.company_subscriptions enable row level security;

-- Profiles: owner can manage their own record. Do not expose worker profiles to customers.
create policy "profile owner reads own" on public.profiles for select using (auth.uid() = id);
create policy "profile owner inserts own" on public.profiles for insert with check (auth.uid() = id);
create policy "profile owner updates own" on public.profiles for update using (auth.uid() = id) with check (auth.uid() = id);

create policy "worker manages own profile" on public.worker_profiles for all
using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "worker manages own tickets" on public.worker_safety_tickets for all
using (auth.uid() = worker_id) with check (auth.uid() = worker_id);

create policy "company manages own profile" on public.company_profiles for all
using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Open jobs are visible to signed-in users; only the owning company can manage them.
create policy "signed in users read open jobs" on public.jobs for select
using (status = 'open' and auth.uid() is not null or auth.uid() = company_id);
create policy "company creates own jobs" on public.jobs for insert
with check (auth.uid() = company_id and exists (
  select 1 from public.profiles p where p.id = auth.uid() and p.role = 'company'
));
create policy "company updates own jobs" on public.jobs for update
using (auth.uid() = company_id) with check (auth.uid() = company_id);
create policy "company deletes own jobs" on public.jobs for delete using (auth.uid() = company_id);

create policy "worker sees own applications" on public.applications for select using (auth.uid() = worker_id);
create policy "company sees applications to own jobs" on public.applications for select using (
  exists (select 1 from public.jobs j where j.id = job_id and j.company_id = auth.uid())
);
create policy "worker submits own application" on public.applications for insert with check (
  auth.uid() = worker_id and exists (
    select 1 from public.profiles p where p.id = auth.uid() and p.role = 'worker'
  )
);
create policy "company updates application status" on public.applications for update using (
  exists (select 1 from public.jobs j where j.id = job_id and j.company_id = auth.uid())
) with check (
  exists (select 1 from public.jobs j where j.id = job_id and j.company_id = auth.uid())
);

create policy "customer manages own quote requests" on public.quote_requests for all
using (auth.uid() = customer_id) with check (auth.uid() = customer_id);

create policy "participants read messages" on public.messages for select
using (auth.uid() = sender_id or auth.uid() = recipient_id);
create policy "sender creates message" on public.messages for insert
with check (auth.uid() = sender_id);
create policy "recipient marks message read" on public.messages for update
using (auth.uid() = recipient_id) with check (auth.uid() = recipient_id);

create policy "company reads own subscription" on public.company_subscriptions for select
using (auth.uid() = company_id);

-- Important: Stripe webhook/service-role writes must run server-side, never from browser code.
-- Storage buckets and private document/photo access policies should be added before accepting uploads.
