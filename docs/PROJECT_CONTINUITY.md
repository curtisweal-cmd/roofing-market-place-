# RoofLink — project continuity and locked decisions

**Purpose:** durable handoff. This records requirements and known status; it is not proof every feature is deployed or secure.

## Product direction
- RoofLink is a roofing-only worker/company/customer marketplace for initial launch, focused on Edmonton, Spruce Grove, and surrounding Alberta communities.
- Start free; no subscriptions or Stripe at initial launch. Build participation and the database before considering monetization.
- Flat roofing and shingling remain separate categories and filters. A journeyman may qualify for both.
- Commercial experience requirements apply only to commercial jobs. Safety expectations apply to both trades.
- Keep UI simple for experienced roofers; target a short critical path (about five taps) for clock-in.
- Other trades are out of scope for the initial roofing product.

## Roles, privacy, matching
- Separate customer, worker, and company experiences.
- Customers must not browse full worker profiles or private documents; at most expose limited experience information where explicitly approved.
- Worker/company messaging only after an active application match.
- Companies require verification before posting jobs.
- Customer quote requests and customer data remain private until deliberate assignment workflow exists.
- Do not expose private safety tickets, contact details, or profile data through broad public reads. Do not create bypass paths around the platform.

## Worker and job workflows
- Worker profiles include experience, tickets/certifications, availability, hourly rate, and base area.
- Company posts and worker applications distinguish flat roofing, shingling, and commercial experience requirements.
- Timesheets include break tracking. A 10-hour example discussed two 15-minute breaks and a 30-minute lunch, with optional additional break; final rules must be configurable and legally reviewed, not hard-coded as universal law.
- Clock-in should be fast. Job number and customer name visible to worker.
- GPS arrival confirmation may provide a sound/confirmation cue; location use must be transparent, permission-based, and limited to intended workflow.
- Sign-in includes safety sheet / FLHA and gear checklist.
- Urgent jobs should cost substantially more (approximately double discussed) to account for urgency and possible refund exposure; this is a proposal to validate, not proof of implementation.
- Quote, refund, worker payment, and dispute rules must be explicit before real transactions.

## Safety and security
- Safety requirements apply to every roofing job.
- Validate safety tickets and commercial experience before relying on them.
- Private Storage buckets and narrowly scoped upload/download policies are required before ticket or roof-photo uploads.
- Test role-based access with separate worker, company, and customer accounts, including denied-access cases.
- Never put Supabase service-role keys, database passwords, or AI provider keys in browser code or GitHub.
- README RLS descriptions are not a substitute for independent security testing.

## AI help
- Roofer Help is intended for signed-in users and practical roofing assistance.
- README describes a 30-question-per-account-per-day limit and free-provider-first routing with Vercel AI Gateway/Gemini fallbacks. Treat as documentation until verified against deployed Edge Function and secrets.
- AI must not replace site-specific safety judgment, applicable code, qualified supervision, or manufacturer instructions.

## Repository-reported implementation (verify before claiming production readiness)
README reports a GitHub Pages app; Supabase Auth for worker/company/customer accounts; shared job posts, applications, safety tickets, quote requests, matched messaging; company verification; SQL setup files supabase/schema.sql, supabase/SECURITY_PATCH.sql, supabase/LAUNCH_SECURITY_HARDENING.sql; and Edge Function supabase/functions/roofer-help.
These are repository claims and require real-device, backend, and security verification.

## Known launch/testing cautions
- Owner previously reported customer signup blocked by email limit during beta. Re-test with distinct accounts and supported auth configuration; do not weaken authentication or share accounts.
- Test worker, company, and customer flows on a real phone.
- Verify signup trigger creates correct role-specific profile.
- Verify customers cannot read worker profiles or safety tickets.
- Verify companies can read applicant details only during permitted application states.
- Verify messages are limited to matched worker/company pairs.
- Verify quote requests remain private.
- Keep uploads disabled until private Storage policies are confirmed.
- No subscriptions or Stripe at initial launch.

## Handoff format
For every material change, record exact commit/PR/issue, what was verified and how (device, account role, test case), what remains unverified or blocked, whether approval is needed, and whether customer data, worker privacy, safety records, schema, or live services are affected.

Never put passwords, API keys, service-role keys, database credentials, or other secrets in GitHub.