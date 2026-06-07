"""
FastAPI dependencies for Themis Enterprise.
"""
from fastapi import Request, Depends, HTTPException, status
from typing import Any

from themis_enterprise.api.auth import get_current_user, TokenPayload

# Alias TokenPayload to User for backwards compatibility in existing APIs
User = TokenPayload

# Alias for endpoints that require an "active" user — equivalent to get_current_user
# (session deactivation/suspension is a future feature)
async def get_current_active_user(
    current_user: TokenPayload = Depends(get_current_user),
) -> TokenPayload:
    """Returns the authenticated user. Extend here when session suspension is implemented."""
    return current_user

async def get_admin_user(
    current_user: TokenPayload = Depends(get_current_user),
) -> TokenPayload:
    """Require the caller to hold the 'admin' role (present in JWT roles claim)."""
    if "admin" not in current_user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required.",
        )
    return current_user

async def get_rbac(
    request: Request,
    current_user: TokenPayload = Depends(get_current_user),
) -> Any:
    """Returns RBAC system initialized with user's roles from JWT."""
    if hasattr(request.state, "rbac"):
        rbac = request.state.rbac
    else:
        from themis_enterprise.compliance.rbac import RBAC
        rbac = RBAC()

    # Seed roles from JWT token's roles claim
    for role in current_user.roles:
        try:
            rbac.assign_role(current_user.user_id, role)
        except ValueError:
            pass # Ignore unknown roles in token

    return rbac

async def get_skill_manager(request: Request) -> Any:
    """Returns SkillManager."""
    if hasattr(request.state, "skill_manager") and request.state.skill_manager is not None:
        return request.state.skill_manager
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="SkillManager not available.",
    )

async def get_audit_store(request: Request) -> Any:
    """Returns AuditStore."""
    if hasattr(request.state, "audit_store") and request.state.audit_store is not None:
        return request.state.audit_store
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="AuditStore not available.",
    )
