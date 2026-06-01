import enum
import functools
import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set

from fastapi import HTTPException, Request, status

logger = logging.getLogger(__name__)

class Permission(enum.Enum):
    """Fine-grained permissions for Themis Enterprise."""
    # Data / Audit
    AUDIT_READ = "read:audit_logs"
    AUDIT_EXPORT = "export:audit_logs"
    # Policies
    READ_POLICIES = "read:policies"
    WRITE_POLICIES = "write:policies"
    DELETE_POLICIES = "delete:policies"
    # Execution
    EXECUTE_TASKS = "execute:tasks"
    CANCEL_TASKS = "cancel:tasks"
    VIEW_TASKS = "view:tasks"
    # Models / Keys
    READ_MODELS = "read:models"
    WRITE_MODELS = "write:models"
    # Skills
    SKILL_CREATE = "create:skills"
    SKILL_SUBMIT_REVIEW = "submit_review:skills"
    SKILL_APPROVE = "approve:skills"
    SKILL_REJECT = "reject:skills"
    # Users / RBAC
    READ_USERS = "read:users"
    WRITE_USERS = "write:users"
    ASSIGN_ROLES = "assign:roles"
    # System
    MANAGE_SYSTEM = "manage:system"

@dataclass(frozen=True)
class Role:
    """Represents a role with a specific set of permissions."""
    name: str
    permissions: frozenset[Permission]
    
    def has_permission(self, permission: Permission) -> bool:
        return permission in self.permissions

class RoleRegistry:
    """Registry containing preset roles."""
    DEVELOPER = Role(
        name="developer",
        permissions=frozenset([
            Permission.VIEW_TASKS,
            Permission.EXECUTE_TASKS,
            Permission.CANCEL_TASKS,
            Permission.READ_MODELS,
            Permission.READ_POLICIES,
            Permission.SKILL_CREATE,
            Permission.SKILL_SUBMIT_REVIEW,
        ])
    )
    
    REVIEWER = Role(
        name="reviewer",
        permissions=frozenset([
            Permission.VIEW_TASKS,
            Permission.READ_MODELS,
            Permission.READ_POLICIES,
            Permission.SKILL_APPROVE,
            Permission.SKILL_REJECT,
        ])
    )
    
    COMPLIANCE_OFFICER = Role(
        name="compliance_officer",
        permissions=frozenset([
            Permission.AUDIT_READ,
            Permission.AUDIT_EXPORT,
            Permission.READ_POLICIES,
            Permission.WRITE_POLICIES,
            Permission.DELETE_POLICIES,
            Permission.READ_MODELS,
        ])
    )
    
    AUDITOR = Role(
        name="auditor",
        permissions=frozenset([
            Permission.AUDIT_READ,
            Permission.AUDIT_EXPORT,
            Permission.READ_POLICIES,
            Permission.VIEW_TASKS,
            Permission.READ_USERS,
        ])
    )
    
    ADMIN = Role(
        name="admin",
        permissions=frozenset(Permission)
    )

    _ROLES = {
        DEVELOPER.name: DEVELOPER,
        REVIEWER.name: REVIEWER,
        COMPLIANCE_OFFICER.name: COMPLIANCE_OFFICER,
        AUDITOR.name: AUDITOR,
        ADMIN.name: ADMIN,
    }

    @classmethod
    def get_role(cls, name: str) -> Optional[Role]:
        return cls._ROLES.get(name)

    @classmethod
    def all_roles(cls) -> List[Role]:
        return list(cls._ROLES.values())
        
    @classmethod
    def get_preset_roles(cls) -> Dict[str, Role]:
        return cls._ROLES.copy()

class RBACError(Exception):
    """Base exception for RBAC errors."""
    pass

class UnauthorizedError(RBACError):
    """Raised when a user does not have required permissions."""
    pass

class RBAC:
    """Role-Based Access Control manager."""
    
    def __init__(self) -> None:
        # In a real app, this would be backed by a database
        # user_id -> set of role names
        self._user_roles: Dict[str, Set[str]] = {}
        self.users: Dict[str, Any] = {} # Mock users dict for testing
    
    def assign_role(self, user_id: str, role_name: str) -> None:
        """Assign a role to a user."""
        if not RoleRegistry.get_role(role_name):
            raise ValueError(f"Role '{role_name}' does not exist.")
            
        if user_id not in self._user_roles:
            self._user_roles[user_id] = set()
        self._user_roles[user_id].add(role_name)
        logger.info(f"Assigned role '{role_name}' to user '{user_id}'.")
        
    def remove_role(self, user_id: str, role_name: str) -> None:
        """Remove a role from a user."""
        if user_id in self._user_roles and role_name in self._user_roles[user_id]:
            self._user_roles[user_id].remove(role_name)
            logger.info(f"Removed role '{role_name}' from user '{user_id}'.")
            
    def get_user_roles(self, user_id: str) -> List[Role]:
        """Get all roles assigned to a user."""
        role_names = self._user_roles.get(user_id, set())
        roles = []
        for name in role_names:
            role = RoleRegistry.get_role(name)
            if role:
                roles.append(role)
        return roles
        
    def get_user_permissions(self, user_id: str) -> Set[Permission]:
        """Get all permissions across all roles for a user."""
        permissions: Set[Permission] = set()
        for role in self.get_user_roles(user_id):
            permissions.update(role.permissions)
        return permissions
        
    def check_permission(self, user_id: str, permission: Permission) -> bool:
        """Check if a user has a specific permission."""
        return permission in self.get_user_permissions(user_id)
        
    def has_permission(self, user_id: str, permission: Permission) -> bool:
        """Alias for check_permission to match tests."""
        return self.check_permission(user_id, permission)
        
    def require_permission(self, user_id: str, permission: Permission) -> None:
        """Require a permission, raising UnauthorizedError if missing."""
        if not self.check_permission(user_id, permission):
            raise UnauthorizedError(f"User '{user_id}' lacks permission '{permission.value}'.")

def require_permissions(permissions: List[Permission], rbac: RBAC) -> Callable:
    """Decorator to protect functions with RBAC."""
    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, user_id: str, **kwargs: Any) -> Any:
            for perm in permissions:
                rbac.require_permission(user_id, perm)
            return func(*args, user_id=user_id, **kwargs)
        return wrapper
    return decorator

class RBACMiddleware:
    """FastAPI middleware for endpoint protection based on RBAC."""
    
    def __init__(self, rbac: RBAC):
        self.rbac = rbac
        
    async def __call__(self, request: Request, call_next: Callable) -> Any:
        # Inject the rbac instance into the request state for use in dependencies
        request.state.rbac = self.rbac
        
        response = await call_next(request)
        return response
