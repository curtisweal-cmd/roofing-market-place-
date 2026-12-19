# RoofLink — Roofing Marketplace

A free early-access roofing marketplace for Edmonton, Spruce Grove and surrounding Alberta communities.

## Product rules

- Flat roofing and Shingling are separate job categories and filters.
- A Journeyman may qualify for both trades.
- Safety requirements apply to both trades.
- Commercial experience requirements apply only to Commercial jobs.
- Customers do not browse worker profiles or private documents.
- Worker/company messaging is available only after an active application match.
- No subscriptions or Stripe are part of the initial launch.

## Current status

The app is live on GitHub Pages and connected to Supabase project `jwggqqjfpbkrddaqpgjb`: real sign-up and login for workers, companies and customers, shared job posts, applications, safety tickets, quote requests and matched messaging. Companies must be verified by RoofLink before they can post jobs.

## Supabase setup

1. Create a Supabase project.
2. In **SQL Editor**, run `supabase/schema.sql`.
3. Run `supabase/SECURITY_PATCH.sql` for automatic account-profile creation.
4. Run `supabase/LAUNCH_SECURITY_HARDENING.sql` for the stricter launch RLS policies.
5. Enable email/password authentication.
6. Configure the app with the Supabase Project URL and public publishable/anon key. Never put a service-role key or database password in browser code or GitHub.
7. Test with separate worker, company and customer accounts before inviting real users.

The signup trigger creates the `profiles` row and matching worker/company profile. Signup metadata should include `role` (`worker`, `company`, or `customer`) and optional `display_name`.

## Security notes

- No broad public SELECT policy is created for `profiles`.
- Customers have no policy to read worker profiles or safety tickets.
- Companies can read applicant worker-profile rows only while the application is submitted, reviewing or accepted.
- Workers can apply only to open jobs in a trade enabled on their worker profile.
- Commercial experience requirements are restricted to commercial projects.
- Messages are limited to worker/company pairs with an active application.
- Customer quote requests remain private to the customer until a deliberate company-assignment workflow is implemented.
- Private Storage buckets and narrowly scoped upload/download policies are required before enabling ticket or roof-photo uploads.

Review the policies with separate test accounts and test both allowed and denied access before production launch. The SQL files are a starting implementation, not a substitute for a full security review.

## Build sequence

1. Connect Supabase Auth and role-based registration/login.
2. Replace local-storage demo data with shared Supabase listings and profiles.
3. Implement job applications and company review workflow.
4. Implement matched worker/company messaging.
5. Implement customer quote assignment and private photo uploads.
6. Verify safety tickets and commercial experience, then run mobile, accessibility and end-to-end tests.

No Supabase URL, public key, service-role key or database password is stored in this repository.

## Roofer Help (AI)

Roofer Help is the Supabase Edge Function `supabase/functions/roofer-help`. It answers signed-in users only, 30 questions per account per day. It tries free AI services first, then Vercel AI Gateway, and Gemini last; add any of these as Edge Function secrets in the Supabase project: `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `AI_GATEWAY_API_KEY` (optional `ROOFLINK_AI_MODEL`), `GEMINI_API_KEY`. No AI key is ever placed in browser code.
