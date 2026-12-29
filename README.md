# Universal Agent Access Layer (UAAL)

FINITE: Agents do not have control; they borrow it.

A locally runnable MVP for temporary, policy-constrained AI-agent access. The implementation prioritises a real server-side authorization path rather than a static dashboard.

## Implemented in this MVP

- Administrator bootstrap registration and login.
- Argon2 password hashing.
- Short-lived signed administrator access tokens and rotating, hashed refresh tokens.
- Organisation-scoped agent registration with one-time API keys.
- Resource registry with file/document records and classifications.
- Explicit allow policies with exact agent/resource scopes and operations; default deny.
- Short-lived signed visitor badges bound to agent, organisation and task.
- Badge expiration and revocation checks.
- Gateway checks badge signature, database badge status, agent status, resource tenant, exact scope and current policy on every request.
- Read/search demonstration access through the gateway. Other resource operations are denied because this MVP connector is read-only.
- Agent permission escalation requests and human approval/rejection. Approval creates a narrow grant; a new badge must be issued.
- Tenant-scoped dashboard data, agent/resource/policy/badge/request/audit screens.
- Hash-chained audit events with a verification endpoint. This is tamper-evident, not immutable against a privileged database administrator; production should export signed checkpoints to immutable storage.
- Seeded demonstration workspace with Finance, HR and Research agents.

## Not production-ready / not implemented

This is a working MVP foundation, not a production security certification. It does not yet provide PostgreSQL Row-Level Security, Alembic migrations, distributed rate limiting, immutable external audit storage, encrypted integration secrets, file malware scanning, content-based classification, real Google Drive/Gmail OAuth connectors, external API/database adapters, SSO/MFA, or a hardened production deployment. The current resource store holds demonstration document content in the database. The UI session token is held in sessionStorage; a production frontend should move to secure HttpOnly cookies and add a strict CSP.

## Quick start on Windows

After extracting the ZIP, open PowerShell in the project root and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\run-local-windows.ps1
```

The script creates the backend virtual environment, installs Python and Node dependencies, then opens separate terminal windows for the API and frontend. It uses local SQLite. First-time dependency installation requires internet access.

## Option A — Run everything with Docker Desktop (recommended)

1. Install Docker Desktop and start it.
2. Extract this project ZIP.
3. In the project root, copy `.env.example` to `.env`.
4. Generate a random secret (at least 32 characters) and replace `JWT_SECRET` in `.env`. Keep the default development environment only for local use.
5. If you change `POSTGRES_PASSWORD`, update the password in `DATABASE_URL` to match.
6. Open a terminal in the project root and run:

```powershell
docker compose up --build
```

7. Open the dashboard: http://localhost:5173
8. Open the API documentation: http://localhost:8000/docs

To stop: press `Ctrl+C`, then run `docker compose down`. To erase the local PostgreSQL data as well, run `docker compose down -v` (destructive).

## Option B — Run backend locally with SQLite (no Docker required)

Open PowerShell in `backend/`:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:DATABASE_URL = "sqlite:///./uaal_dev.db"
$env:JWT_SECRET = "replace-this-with-a-long-random-local-secret-123456"
$env:ENVIRONMENT = "development"
uvicorn app.main:app --reload
```

Open another PowerShell window in `frontend/`:

```powershell
npm install
$env:VITE_API_URL = "http://localhost:8000/api/v1"
npm run dev
```

Then open http://localhost:5173. For local use, SQLite is created automatically. For PostgreSQL, use Option A or set a valid PostgreSQL `DATABASE_URL`.

## First-time setup

1. Open the frontend and create the first administrator/workspace. Bootstrap registration closes after that first account.
2. Sign in.
3. On Overview, choose **Load demonstration workspace**.
4. Save the three agent API keys shown once. The Finance Agent can access the Q4 Financial Report, the HR Agent can access the Employee Handbook, and the Research Agent can access its assigned research/public documents.
5. Open Visitor Badges and issue a badge using an agent ID and task ID. Badge lifetime is limited to 60–3600 seconds.
6. Use the badge token as a Bearer token to call the gateway.

Example gateway request:

```bash
curl -X POST "http://localhost:8000/api/v1/gateway/resources/RESOURCE_UUID?operation=read" \
  -H "Authorization: Bearer VISITOR_BADGE_TOKEN"
```

The gateway returns the resource content only when the badge and current policy both permit the operation.

## Agent escalation example

```bash
curl -X POST "http://localhost:8000/api/v1/agent/access-requests" \
  -H "X-Agent-Key: AGENT_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"resource_id":"RESOURCE_UUID","operation":"read","justification":"Explain the task need in at least ten characters."}'
```

An administrator reviews the request in Access Requests. If approved, issue a new badge to include the newly approved permission.

## Tests

From `backend/`:

```powershell
pip install -r requirements.txt
$env:DATABASE_URL = "sqlite:///./test_uaal.db"
$env:JWT_SECRET = "test-secret-long-enough-for-automated-tests-123456"
$env:PYTHONPATH = "."
pytest -q
```

## Supabase and Google sign-in setup

1. Create a Supabase project and copy the project URL and anonymous key.
2. In Supabase Authentication > Providers, enable Google and configure the Google OAuth client.
3. Set `Site URL` and add `http://localhost:5173` plus the production frontend URL under `Redirect URLs`.
4. Copy the Supabase JWT secret into `SUPABASE_JWT_SECRET`.
5. Set `DATABASE_URL` to the Supabase PostgreSQL connection URL with SSL enabled.
6. Set the frontend `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` values.
7. Restart the backend and frontend.

## Stripe setup

1. Create Stripe test-mode products and monthly recurring prices for Pro and Enterprise.
2. Set `STRIPE_SECRET_KEY`, `STRIPE_PRO_PRICE_ID`, and `STRIPE_ENTERPRISE_PRICE_ID`.
3. Create a webhook for `/api/v1/billing/webhook` and subscribe to:
   - `checkout.session.completed`
   - `customer.subscription.updated`
   - `customer.subscription.deleted`
4. Set `STRIPE_WEBHOOK_SECRET` to the webhook signing secret.
5. Configure Stripe Billing Portal in the Stripe Dashboard.

Use `.env.example` as the complete environment-variable template. Provider values are intentionally left as placeholders until real accounts and keys are supplied.

## Main API endpoints

- `POST /api/v1/auth/register`, `/login`, `/refresh`, `/logout`
- `GET /api/v1/me`, `/dashboard`
- `GET/POST /api/v1/agents`; `PATCH /api/v1/agents/{id}/{suspend|activate|revoke}`
- `GET/POST /api/v1/resources`
- `GET/POST /api/v1/policies`
- `GET/POST /api/v1/badges`; `POST /api/v1/badges/{id}/revoke`
- `POST /api/v1/gateway/resources/{resource_id}?operation=read|search`
- `POST /api/v1/agent/access-requests`
- `GET /api/v1/access-requests`; `POST /api/v1/access-requests/{id}/review`
- `GET /api/v1/audit`; `GET /api/v1/audit/verify`
- `POST /api/v1/demo/seed`
