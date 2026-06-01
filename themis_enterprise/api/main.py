"""
Main entry point for Themis Enterprise FastAPI Server.
"""

from fastapi import FastAPI
from contextlib import asynccontextmanager

from themis_enterprise.api.skills_api import app as skills_app
from themis_enterprise.api.audit_api import app as audit_app
from themis_enterprise.storage.audit_store import AuditStore
from themis_enterprise.skills.skill_manager import SkillManager
from themis_enterprise.compliance.rbac import RBAC, RoleRegistry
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
skill_manager = None # Will be initialized in lifespan once DB is connected

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    await audit_store.connect()
    
    global skill_manager
    skill_manager = SkillManager(pool=audit_store.pool, audit_store=audit_store)
    
    # Initialize basic RBAC state for testing/demo
    rbac.assign_role("mock_user_id", RoleRegistry.ADMIN.name)
    
    yield
    
    # Shutdown
    await audit_store.disconnect()

app = FastAPI(
    title="Themis Enterprise API",
    version="1.0.0",
    description="Compliance-hardened agent API with immutable audit logs and RBAC.",
    lifespan=lifespan,
)

# Sub-mount routers (FastAPI apps can be mounted as sub-apps)
app.mount("/skills", skills_app)
app.mount("/audit", audit_app)

# Inject dependencies via middleware
@app.middleware("http")
async def inject_dependencies(request, call_next):
    request.state.audit_store = audit_store
    request.state.skill_manager = skill_manager
    request.state.rbac = rbac
    
    response = await call_next(request)
    return response

@app.post("/auth/token")
async def generate_test_token(user_id: str, email: str, roles: list[str]):
    """Generate a test JWT token for manual verification."""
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
