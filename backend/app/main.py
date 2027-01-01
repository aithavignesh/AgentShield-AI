"""FastAPI application entrypoint for AgentShield AI."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded

from app.api import (
    agent,
    approvals,
    attacks,
    audit,
    auth,
    connectors_platform,
    connectors_v2,
    gateway_v2,
    mcp_server,
    monitoring_v2,
    org,
    policies,
    provenance,
    security,
    settings as settings_router,
    v3_analytics,
)
from app.api.deps import limiter
from app.core.config import get_settings
from app.database.session import SessionLocal, engine
from app.database.seed import seed_all
from app.database.tenant_rls import system_rls_context
from app.models import Base

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings.validate_production_security()
    # Ensure schema exists and demo seed data is loaded on non-production startups
    Base.metadata.create_all(bind=engine)
    if settings.APP_ENV.lower() != "production" or settings.ALLOW_DEMO_SEED_IN_PRODUCTION:
        db = SessionLocal()
        try:
            with system_rls_context(db, reason="startup_seed"):
                seed_all(db)
        finally:
            db.close()
    yield


app = FastAPI(
    title="AgentShield AI Security Gateway API",
    description=(
        "Context-Aware Runtime Security Gateway for Generative AI Agents. "
        "Intercepts every agent tool call for prompt injection, provenance tracking, "
        "user intent alignment, policy enforcement, and human-in-the-loop approval."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.state.limiter = limiter


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(_request: Request, _exc: RateLimitExceeded):
    return JSONResponse(
        status_code=429,
        content={"detail": "Rate limit exceeded. Please retry shortly."},
    )


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# Register CORSMiddleware LAST so it is outermost in the ASGI stack and handles
# OPTIONS preflight requests before security_headers_middleware or route handlers.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_origin_regex=settings.active_cors_origin_regex,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "Accept",
        "Origin",
        "X-Requested-With",
        "X-Organization-ID",
        "X-Agent-API-Key",
        "X-Agent-Token",
        "X-Request-Timestamp",
        "X-Request-Signature",
        "X-Request-Id",
        "X-Reauth-Password",
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
    ],
    expose_headers=["Content-Disposition", "Mcp-Session-Id", "MCP-Protocol-Version"],
    max_age=600,
)


@app.get("/health", tags=["Health"])
def public_health():
    return {"status": "ok", "service": settings.APP_NAME}


app.include_router(auth.router)
app.include_router(agent.router)
app.include_router(security.router)
app.include_router(provenance.router)
app.include_router(approvals.router)
app.include_router(policies.router)
app.include_router(attacks.router)
app.include_router(audit.router)
app.include_router(settings_router.router)
app.include_router(gateway_v2.router)
app.include_router(connectors_v2.router)
app.include_router(connectors_platform.router)
app.include_router(mcp_server.router)
app.include_router(monitoring_v2.router)
app.include_router(v3_analytics.router)
app.include_router(org.router)
