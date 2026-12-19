# RoofLink — Roofing Marketplace

A first-pass multi-portal roofing marketplace for Edmonton, Spruce Grove and surrounding Alberta communities.

## What's in this first commit

- Responsive Worker / Company / Customer portal shell.
- Separate Flat roofing and Shingling categories.
- Worker job browsing and demo applications.
- Company demo job posting with Residential / Commercial distinction.
- Customer demo quote request form.
- Worker profile form and basic message/billing screens.
- Supabase starter schema with row-level security policies.

## Current status — important

**The browser app is currently a front-end demo.** Forms save to the current browser's local storage only. There is no live account system, shared database, messaging delivery, file upload, subscription checkout or payment processing yet. The demo seed jobs are examples, not real job offers or employers.

## Deployment

The current `index.html` can be hosted as a static site (GitHub Pages, Netlify, or similar). For the live app, connect Supabase and use a server-side function for Stripe.

## Supabase setup

1. Create a Supabase project.
2. Open **SQL Editor** and run `supabase/schema.sql`.
3. Configure Authentication (email/password first; add OAuth later if wanted).
4. Add signup logic that creates a `profiles` row and the matching worker/company profile.
5. Add private Storage buckets and policies before enabling worker-ticket or customer roof-photo uploads.
6. Review every RLS policy with test accounts for worker, company, customer and admin before launch.

The schema deliberately separates the two roofing trades. Journeyman workers can set both trade flags. Commercial experience can only be required on a Commercial job. Safety tickets can be required on either trade. Customer-facing views must never expose worker profiles.

## Stripe setup

1. Create company subscription products and monthly recurring Prices in Stripe.
2. Store Stripe secret keys only in Supabase Edge Function secrets (never in `index.html` or public GitHub files).
3. Implement a server-side Checkout Session function and Customer Portal function.
4. Add a signed webhook that updates `company_subscriptions` after verified Stripe events.
5. Test checkout, cancellation, failed payment and renewal in Stripe test mode before live mode.

No Stripe keys, webhook secret, Supabase URL or keys are included in this repository.

## Planned implementation sequence

1. Worker and company portals with real Supabase auth and role-based navigation.
2. Customer quote workflow and private photo uploads.
3. Applications, company-worker matching and participant-only messaging.
4. Stripe monthly subscriptions and billing portal.
5. Verification workflow for commercial experience and safety tickets.
6. RLS, accessibility, mobile and end-to-end testing before launch.

## Product rules

- Flat roofing and Shingling remain separate job categories and filters.
- A Journeyman may qualify for both categories.
- Safety-ticket requirements apply to both trades.
- Commercial experience requirements apply only to Commercial jobs.
- Customers may see only limited worker experience indicators when relevant, never private worker profiles or documents.
- Worker-company communication becomes available only after an appropriate application or match.
