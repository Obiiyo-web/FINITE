# Product Hunt Launch Draft

## Listing

**Name:** FINITE

**Tagline:** Short-lived, policy-bound access for AI agents

**Short description:** FINITE is an access-control MVP that lets workspace admins register agents, define exact resource and operation policies, issue expiring visitor badges, and audit gateway decisions.

**Topics:** Artificial Intelligence, Developer Tools, Security, SaaS

**Launch assets to prepare:** Product logo; dashboard overview screenshot with synthetic data; short screen recording showing registration, agent creation, policy, badge issuance, allowed read, and denied read. Do not include credentials, tokens, real customer data, or secrets in screenshots/video.

## Maker comment

Hi Product Hunt. I built FINITE to explore a practical question: what if an AI agent borrowed narrowly scoped access for one task instead of holding broad, long-lived credentials?

This MVP gives an administrator a way to register agents, define resource-level allow policies, issue short-lived task-bound badges, and check each gateway request against current policy. It also records tamper-evident audit events and includes a local demonstration integration.

FINITE is an early-stage MVP, not a security certification. External integrations currently sync metadata rather than provider document contents, and production use needs a properly configured API host, persistent database, secrets management, and a security review. I’d especially value feedback on the access workflow and what evidence teams need before trusting an agent with sensitive resources.

## Launch-day checklist

- Deploy and verify the production frontend and API before scheduling the launch.
- Use a production database, unique secrets, TLS, and a working health check.
- Test registration/login, one allowed gateway read, one denied read, badge expiration/revocation, and audit verification.
- Test Google sign-in and Stripe only if those providers are fully configured; otherwise mark them unavailable in the listing.
- Capture screenshots and video using seeded synthetic data only.
- Set up support/contact details and a concise public privacy policy before collecting real user data.
- Ensure Product Hunt claims match the deployed feature set and known limitations above.
- Submit through the Product Hunt account as the maker. Do not promise launch-date placement or solicit votes in exchange for rewards.
