# Deployment Guide

FINITE deploys as a Vite frontend and a separate FastAPI API. Vercel hosts the frontend; deploy the API to a Python-capable host with persistent PostgreSQL. The API uses SQLAlchemy tables created at startup, so set up a dedicated persistent database before exposing the service. Do not use SQLite for production.

For Render, the root-level `render.yaml` defines the API service and managed database. Create a new Blueprint from this GitHub repository, then set `FRONTEND_ORIGIN` and `INTEGRATION_ENCRYPTION_KEY` in the Render dashboard after the Vercel domain is known. Configure optional Supabase and Stripe secrets only when those features are ready.

## 1. Prepare production services

1. Provision a PostgreSQL database with TLS and backups. Use a least-privilege database user.
2. Deploy `backend/` to a Python 3.12 host. The start command is `uvicorn app.main:app --host 0.0.0.0 --port $PORT` (adapt `$PORT` syntax to the provider).
3. Configure the backend environment variables below. Keep secrets in the host's secret manager, never in source control or `VITE_*` variables.
4. Deploy `frontend/` as a Vercel project. Set the project root to `frontend`, framework preset to Vite, build command to `npm run build`, and output directory to `dist`.
5. Set Vercel project environment variables and redeploy. Add the Vercel URL to Supabase Auth's allowed Site URL and Redirect URLs if Google sign-in is enabled.
6. After both deployments are healthy, verify the frontend login, create an agent and resource, issue a least-privilege badge, and test an authorized read. Verify a denied read as well.

## 2. Backend environment

Required:

- `ENVIRONMENT=production`
- `DATABASE_URL=postgresql+psycopg://...` (URL-encode special characters; use the provider's TLS parameters)
- `JWT_SECRET` (unique random value of at least 32 characters)
- `FRONTEND_ORIGIN=https://your-vercel-domain`
- `INTEGRATION_ENCRYPTION_KEY` (Fernet key generated with `cryptography.fernet.Fernet.generate_key()`)

Optional, only when enabling those features:

- `SUPABASE_URL`, `SUPABASE_ANON_KEY`, and `SUPABASE_JWT_SECRET` for Google identity exchange
- `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, and configured Stripe price IDs for paid checkout and webhook synchronization
- `ENVIRONMENT`, `API_PREFIX`, `ACCESS_TOKEN_MINUTES`, and `REFRESH_TOKEN_DAYS` as needed

`FRONTEND_ORIGIN` currently accepts one origin. Set it to the exact production frontend origin, with no trailing path. Backend health check: `https://your-api-domain/health`.

## 3. Vercel environment

Set these in Vercel under Project Settings > Environment Variables:

- `VITE_API_URL=https://your-api-domain/api/v1`
- `VITE_SUPABASE_URL=https://your-project.supabase.co` when Google sign-in is enabled
- `VITE_SUPABASE_ANON_KEY=your-public-anon-or-publishable-key` when Google sign-in is enabled

The Supabase anon/publishable key is intended for browser use. Never set a Supabase service-role key, JWT signing secret, Stripe secret, database credential, or integration encryption key as a `VITE_*` variable.

## 4. Stripe

Configure Stripe test mode first. Set the backend's secret key, webhook signing secret, and price IDs; register `https://your-api-domain/api/v1/billing/webhook`; and subscribe to `checkout.session.completed`, `customer.subscription.updated`, and `customer.subscription.deleted`. Validate checkout and webhook synchronization before switching to live mode. Workspace owners currently receive administrator access without payment, so validate paid billing with a non-owner role or update the product's billing model before claiming owner checkout is live.

## 5. Known deployment constraints

- Vercel hosts the frontend only. This repository's backend needs a persistent database and a Python application host.
- `local_files` integrations read files from the API server's filesystem. They do not access files on a user's computer; use only server-mounted files in a trusted deployment.
- Google Drive, Google Docs, Gmail, Notion, Microsoft, Dropbox, Slack, GitHub, and REST integrations currently sync resource metadata. The MVP does not yet fetch protected document contents from those providers into the gateway.
- Database schema creation runs on startup; this project does not yet ship Alembic migrations. Back up the database and test upgrades before production use.
- Review authentication, audit retention, rate limiting, monitoring, backups, incident response, and security posture before handling real sensitive data. This MVP is not a production security certification.

## 6. Release checks

From `backend/`, run the backend tests with a dedicated disposable SQLite test database. From `frontend/`, run `npm run build`. Current baseline includes one failing provider-matrix assertion: it expects external provider IDs in `resource_ids`, while the API returns internal resource UUIDs and stores the external IDs in metadata. Do not describe the entire backend suite as green until that assertion is corrected and the suite passes.
