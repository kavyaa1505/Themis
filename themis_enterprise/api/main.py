"""
Main entry point for Themis Enterprise FastAPI Server.
"""

from fastapi import FastAPI
from contextlib import asynccontextmanager

from themis_enterprise.api.skills_api import router as skills_router
from themis_enterprise.api.audit_api import router as audit_router
from themis_enterprise.storage.audit_store import AuditStore
from themis_enterprise.skills.skill_manager import SkillManager
from themis_enterprise.compliance.rbac import RBAC
import os

# App state configuration — all values must come from environment variables
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL environment variable is not set. "
        "Example: postgresql://themis:yourpassword@localhost:5432/themis_audit"
    )

# Initialize global dependencies
audit_store = AuditStore(db_url=DATABASE_URL)
rbac = RBAC()
skill_manager = None  # Will be initialized in lifespan once DB is connected

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    await audit_store.connect()

    global skill_manager
    skill_manager = SkillManager(pool=audit_store.pool, audit_store=audit_store)

    # NOTE: Roles are determined from the JWT token's `roles` claim.
    # DB-backed role persistence is tracked as a follow-on task (see RBAC tables in migration).

    yield

    # Shutdown
    await audit_store.disconnect()

app = FastAPI(
    title="Themis Enterprise API",
    version="1.0.0",
    description="Compliance-hardened agent API with immutable audit logs and RBAC.",
    lifespan=lifespan,
)

# Include routers directly on the parent app so all routes share the same middleware chain.
# Using app.mount() for sub-apps would break dependency injection middleware.
app.include_router(skills_router, prefix="/skills")
app.include_router(audit_router, prefix="/audit")

# Inject dependencies via middleware
@app.middleware("http")
async def inject_dependencies(request, call_next):
    request.state.audit_store = audit_store
    request.state.skill_manager = skill_manager
    request.state.rbac = rbac

    response = await call_next(request)
    return response

# Token generation endpoint — only active in DEBUG_MODE for local development.
# NEVER enable DEBUG_MODE in production; it allows minting arbitrary JWTs.
_DEBUG_MODE = os.getenv("DEBUG_MODE", "").lower() == "true"

if _DEBUG_MODE:
    @app.post("/auth/token", tags=["debug"])
    async def generate_test_token(user_id: str, email: str, roles: list[str]):
        """
        [DEBUG ONLY] Generate a JWT token for manual testing.
        Only available when DEBUG_MODE=true. Disabled in production.
        """
        from themis_enterprise.api.auth import create_token
        token = create_token(user_id, email, roles)
        return {"access_token": token, "token_type": "bearer"}

@app.get("/health")
async def health_check():
    """Liveness probe."""
    return {"status": "healthy"}

@app.get("/ready")
async def readiness_check():
    """Readiness probe."""
    if audit_store.pool:
        return {"status": "ready"}
    return {"status": "not_ready"}

