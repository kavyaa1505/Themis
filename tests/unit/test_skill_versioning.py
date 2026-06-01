import pytest
from unittest.mock import AsyncMock, MagicMock
from themis_enterprise.skills.skill_manager import SkillManager, SkillStatus, SkillVersion

class MockAuditStore:
    async def append(self, event):
        pass

@pytest.mark.asyncio
async def test_skill_lifecycle():
    mock_conn = AsyncMock()
    mock_conn.fetchval.return_value = 0
    
    # Setup row returns for the various state transitions
    mock_conn.fetchrow.side_effect = [
        # 1. get_skill_version during submit_for_review
        {
            'skill_id': 'math_skill', 'version': 1, 'content': 'def add(a, b): return a + b',
            'created_by': 'dev-1', 'created_at': None, 'approval_status': 'draft',
            'approved_by': None, 'approved_at': None, 'rejection_reason': None,
            'content_hash': 'hash', 'signature': 'sig'
        },
        # 2. get_skill_version during approve_skill
        {
            'skill_id': 'math_skill', 'version': 1, 'content': 'def add(a, b): return a + b',
            'created_by': 'dev-1', 'created_at': None, 'approval_status': 'pending_review',
            'approved_by': None, 'approved_at': None, 'rejection_reason': None,
            'content_hash': 'hash', 'signature': 'sig'
        },
        # 3. load_skill fetchrow
        {
            'skill_id': 'math_skill', 'version': 1, 'content': 'def add(a, b): return a + b',
            'created_by': 'dev-1', 'created_at': None, 'approval_status': 'approved',
            'approved_by': 'reviewer-1', 'approved_at': None, 'rejection_reason': None,
            'content_hash': 'hash', 'signature': 'sig'
        }
    ]
    
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn
    
    audit_store = MockAuditStore()
    manager = SkillManager(mock_pool, audit_store)
    
    # Bypass actual crypto for the unit test lifecycle
    manager._sign_skill = MagicMock(return_value="mock_sig")
    manager._verify_skill_signature = MagicMock(return_value=True)
    
    # Create
    skill = await manager.create_skill("math_skill", "def add(a, b): return a + b", "dev-1", auto_submit=False)
    assert skill.status == SkillStatus.DRAFT
    
    # Submit
    await manager.submit_for_review("math_skill", 1, "dev-1")
    
    # Approve
    await manager.approve_skill("math_skill", 1, "reviewer-1", "Looks good")
    
    # Load
    loaded_skill = await manager.load_skill("math_skill", "agent-1")
    assert loaded_skill.skill_id == "math_skill"
