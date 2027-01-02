# AgentShield AI — Staging & Cloud Deployment Guide

This guide configures an isolated **staging** deployment using:
- **Render Managed PostgreSQL**: `agentshield-staging-db`
- **Render Web Service (FastAPI Backend)**: `agentshield-backend-staging`
- **Render Web Service (External LangGraph Agent Demo)**: `agentshield-external-agent-staging`
- **Vercel Preview Deployment (Next.js 15 Frontend)**

---

## 1. Prerequisites & Account Connections

1. **Render Account** (`https://dashboard.render.com`): Connect your GitHub repository `aithavignesh/AgentShield-AI` and deploy the root [render.yaml](../render.yaml) Blueprint from branch `feature/external-agent-demo`.
2. **Vercel Account** (`https://vercel.com`): Import `aithavignesh/AgentShield-AI` with **Root Directory** set to `frontend`, branch `feature/external-agent-demo` (preview deployment).

---

## 2. Environment Variables

### Render Backend (`agentshield-backend-staging`)
Configured automatically in `render.yaml`:
- `DATABASE_URL` — Injected via `fromDatabase: agentshield-staging-db` (`postgres://` and `postgresql://` URLs are automatically normalized to `postgresql+psycopg://` by `backend/app/core/config.py`).
- `APP_ENV=staging`
- `SECRET_KEY` — Auto-generated 64-char secret via Render `generateValue: true`.
- `ENABLE_SENTENCE_TRANSFORMERS=false` — Uses lightweight scikit-learn TF-IDF semantic similarity cleanly within 512 MB RAM.
- `GATEWAY_FAIL_CLOSED=true`
- `CORS_ORIGINS` — Set to your exact Vercel preview/staging origin (e.g. `https://<your-preview>.vercel.app`).
- `CORS_ORIGIN_REGEX` — `^https://([a-z0-9-]+-)?agent-?shield[a-z0-9-]*\.vercel\.app$`

### Render External Agent Demo (`agentshield-external-agent-staging`)
- `AGENTSHIELD_BASE_URL` — Set to the public HTTPS URL of `agentshield-backend-staging` (e.g. `https://agentshield-backend-staging.onrender.com`).
- `AGENTSHIELD_FRONTEND_URL` — Set to your Vercel frontend preview URL.

### Vercel Frontend (`frontend/`)
- `NEXT_PUBLIC_API_URL` — Set to the public HTTPS URL of `agentshield-backend-staging` (e.g. `https://agentshield-backend-staging.onrender.com`) in Vercel **Preview Environment Variables**, then trigger a redeploy so Next.js bakes the HTTPS origin cleanly.

---

## 3. Staging Database Migrations & Health Check

Render runs:
```bash
alembic upgrade head && python -m app.database.seed && uvicorn app.main:app --host 0.0.0.0 --port $PORT
```

Verify live endpoints:
- Backend health: `GET https://<backend-url>/health`
- API OpenAPI docs: `GET https://<backend-url>/docs`
- Gateway v2 health: `GET https://<backend-url>/api/v2/gateway/health`
- External agent demo: `GET https://<external-agent-url>/` and `GET https://<external-agent-url>/api/demo/status`

---

## 4. Public HTTP Verification Checklist (ALLOW, BLOCK, REQUIRE_APPROVAL, WebSocket, Persistence)

1. Verify CORS preflight (`OPTIONS /api/auth/login`) returns `Access-Control-Allow-Origin` matching your Vercel preview URL.
2. Sign in on the Vercel frontend (`admin@agentshield.local` / `AdminShield123!` or custom seeded password) and verify WebSocket stream connects (`wss://<backend-url>/api/v2/monitor/ws`).
3. Register the external agent in the external demo UI (`POST https://<external-agent-url>/api/demo/register`).
4. Run **Scenario A** (`ALLOW` -> `search_documents` executes), **Scenario B** (`BLOCK` -> injected `send_email` halted), and **HITL Approval Demo** (`REQUIRE_APPROVAL` -> pending in AgentShield `/approvals`, executed only after approval).
5. Restart `agentshield-backend-staging` on Render and confirm seeded accounts, registered agents, approval decisions, and audit logs remain persisted in PostgreSQL.
