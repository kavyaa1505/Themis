"""
FastAPI dependencies for Themis Enterprise.
"""
from fastapi import Request, Depends
from typing import Any
from pydantic import BaseModel

from themis_enterprise.api.auth import get_current_user, TokenPayload

# Alias TokenPayload to User for backwards compatibility in existing APIs
User = TokenPayload

async def get_rbac(request: Request) -> Any:
    """Returns RBAC system."""
    if hasattr(request.state, "rbac"):
        return request.state.rbac
    # Fallback to a mock for tests without middleware
    from themis_enterprise.compliance.rbac import RBAC
    return RBAC()

async def get_skill_manager(request: Request) -> Any:
    """Returns SkillManager."""
    if hasattr(request.state, "skill_manager"):
        return request.state.skill_manager
    return None

async def get_audit_store(request: Request) -> Any:
    """Returns AuditStore."""
    if hasattr(request.state, "audit_store"):
        return request.state.audit_store
    return None
