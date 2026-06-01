import pytest
from themis_enterprise.compliance.rbac import Role, Permission, RoleRegistry, RBAC

def test_role_registry():
    roles = RoleRegistry.get_preset_roles()
    assert "developer" in roles
    assert "admin" in roles
    
    admin_role = roles["admin"]
    assert admin_role.has_permission(Permission.SKILL_CREATE)

def test_rbac_assignments():
    rbac = RBAC()
    rbac.users["user-1"] = type('User', (), {'user_id': 'user-1', 'roles': set(), 'active': True})()
    
    rbac.assign_role("user-1", "developer")
    
    assert rbac.has_permission("user-1", Permission.SKILL_CREATE)
    assert not rbac.has_permission("user-1", Permission.SKILL_APPROVE)
    
    rbac.assign_role("user-1", "admin")
    assert rbac.has_permission("user-1", Permission.SKILL_APPROVE)
