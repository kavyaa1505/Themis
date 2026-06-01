"""
Skill versioning and approval workflow.

State machine:
DRAFT → (submit) → PENDING_REVIEW → (approve) → APPROVED
                  ↓ (reject)
                  REJECTED (back to DRAFT for revision)

Approved skills cannot be edited; new version required.
"""

from enum import Enum
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, List
import hashlib
import asyncpg
import nacl.signing
from themis_enterprise.storage.audit_store import AuditStore, AuditEvent, EventCategory
from themis_enterprise.crypto.key_manager import KeyManager


class SkillStatus(str, Enum):
    DRAFT = "draft"
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    DEPRECATED = "deprecated"


@dataclass
class SkillVersion:
    """Single version of a skill."""
    skill_id: str
    version: int
    content: str
    created_by: str
    created_at: datetime
    status: SkillStatus = SkillStatus.DRAFT
    approved_by: Optional[str] = None
    approved_at: Optional[datetime] = None
    rejection_reason: Optional[str] = None
    content_hash: Optional[str] = None
    signature: Optional[str] = None
    
    def compute_hash(self) -> str:
        """SHA256 of skill content."""
        return hashlib.sha256(self.content.encode()).hexdigest()


class SkillManager:
    """Manage skill lifecycle with approval workflow."""
    
    def __init__(self, pool: asyncpg.Pool, audit_store: AuditStore, key_manager: Optional[KeyManager] = None):
        self.pool = pool
        self.audit_store = audit_store
        self.key_manager = key_manager or KeyManager()
    
    async def create_skill(
        self,
        skill_id: str,
        content: str,
        creator_id: str,
        auto_submit: bool = True,
    ) -> SkillVersion:
        """
        Create new skill in DRAFT status.
        
        If auto_submit=True, immediately move to PENDING_REVIEW.
        """
        # Get next version number
        version = await self._get_next_version(skill_id)
        
        skill = SkillVersion(
            skill_id=skill_id,
            version=version,
            content=content,
            created_by=creator_id,
            created_at=datetime.utcnow(),
            status=SkillStatus.DRAFT,
        )
        
        skill.content_hash = skill.compute_hash()
        skill.signature = self._sign_skill(skill)
        
        # Save to database
        async with self.pool.acquire() as conn:
            await conn.execute("""
                INSERT INTO skill_versions (
                    skill_id, version, content, created_by, created_at, approval_status,
                    content_hash, signature
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """, 
                skill.skill_id, skill.version, skill.content, skill.created_by,
                skill.created_at, skill.status.value, skill.content_hash, skill.signature,
            )
        
        # Log creation
        await self.audit_store.append(AuditEvent(
            category=EventCategory.SKILL_SIGN,
            actor=creator_id,
            action="create_skill",
            resource=skill_id,
            details={'version': version, 'status': 'draft'},
            rationale=f"Created skill {skill_id} v{version}",
        ))
        
        if auto_submit:
            await self.submit_for_review(skill_id, version, creator_id)
        
        return skill
    
    async def submit_for_review(
        self,
        skill_id: str,
        version: int,
        submitted_by: str,
        description: str = "",
    ) -> None:
        """Move skill from DRAFT to PENDING_REVIEW."""
        skill = await self.get_skill_version(skill_id, version)
        
        if skill.status != SkillStatus.DRAFT:
            raise ValueError(f"Can only submit DRAFT skills (current: {skill.status})")
        
        async with self.pool.acquire() as conn:
            await conn.execute("""
                UPDATE skill_versions
                SET approval_status = $1
                WHERE skill_id = $2 AND version = $3
            """, SkillStatus.PENDING_REVIEW.value, skill_id, version)
        
        await self.audit_store.append(AuditEvent(
            category=EventCategory.APPROVAL_REQUEST,
            actor=submitted_by,
            action="submit_skill_for_review",
            resource=skill_id,
            details={'version': version, 'description': description},
            rationale=f"Submitted {skill_id} v{version} for review",
        ))
    
    async def approve_skill(
        self,
        skill_id: str,
        version: int,
        approver_id: str,
        approval_note: str = "",
    ) -> None:
        """
        Approve skill (PENDING_REVIEW → APPROVED).
        
        Requires SKILL_APPROVE permission (checked by API layer).
        """
        skill = await self.get_skill_version(skill_id, version)
        
        if skill.status != SkillStatus.PENDING_REVIEW:
            raise ValueError(f"Can only approve PENDING_REVIEW skills (current: {skill.status})")
        
        # Re-sign to reflect approval
        skill.approved_by = approver_id
        skill.approved_at = datetime.utcnow()
        skill.signature = self._sign_skill(skill)
        
        async with self.pool.acquire() as conn:
            await conn.execute("""
                UPDATE skill_versions
                SET approval_status = $1, approved_by = $2, approved_at = $3, signature = $4
                WHERE skill_id = $5 AND version = $6
            """, 
                SkillStatus.APPROVED.value, approver_id, skill.approved_at,
                skill.signature, skill_id, version,
            )
        
        await self.audit_store.append(AuditEvent(
            category=EventCategory.APPROVAL_GRANT,
            actor=approver_id,
            action="approve_skill",
            resource=skill_id,
            details={'version': version, 'note': approval_note},
            rationale=f"Approved {skill_id} v{version}",
            compliance_check="skill_approval_required",
        ))
    
    async def reject_skill(
        self,
        skill_id: str,
        version: int,
        rejector_id: str,
        reason: str,
    ) -> None:
        """Reject skill (PENDING_REVIEW → REJECTED)."""
        skill = await self.get_skill_version(skill_id, version)
        
        if skill.status != SkillStatus.PENDING_REVIEW:
            raise ValueError(f"Can only reject PENDING_REVIEW skills (current: {skill.status})")
        
        async with self.pool.acquire() as conn:
            await conn.execute("""
                UPDATE skill_versions
                SET approval_status = $1, rejection_reason = $2
                WHERE skill_id = $3 AND version = $4
            """, SkillStatus.REJECTED.value, reason, skill_id, version)
        
        await self.audit_store.append(AuditEvent(
            category=EventCategory.APPROVAL_DENY,
            actor=rejector_id,
            action="reject_skill",
            resource=skill_id,
            details={'version': version, 'reason': reason},
            rationale=f"Rejected {skill_id} v{version}: {reason}",
        ))
    
    async def load_skill(self, skill_id: str, actor_id: str) -> SkillVersion:
        """
        Load approved skill for execution.
        
        Verifies signature before loading.
        Raises ValueError if not approved.
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("""
                SELECT * FROM skill_versions
                WHERE skill_id = $1 AND approval_status = $2
                ORDER BY version DESC LIMIT 1
            """, skill_id, SkillStatus.APPROVED.value)
        
        if not row:
            raise ValueError(f"No approved version of {skill_id}")
        
        skill = self._row_to_skill(row)
        
        # Verify signature
        if not self._verify_skill_signature(skill):
            raise ValueError(f"Skill {skill_id} v{skill.version}: signature invalid!")
        
        await self.audit_store.append(AuditEvent(
            category=EventCategory.SKILL_LOAD,
            actor=actor_id,
            action="load_skill",
            resource=skill_id,
            details={'version': skill.version, 'approved_by': skill.approved_by},
            rationale=f"Loaded approved skill {skill_id} v{skill.version}",
        ))
        
        return skill
    
    async def deprecate_skill(self, skill_id: str, deprecator_id: str) -> None:
        """Mark all versions of a skill as deprecated."""
        async with self.pool.acquire() as conn:
            await conn.execute("""
                UPDATE skill_versions
                SET approval_status = $1
                WHERE skill_id = $2
            """, SkillStatus.DEPRECATED.value, skill_id)
        
        await self.audit_store.append(AuditEvent(
            category=EventCategory.CONFIG_CHANGE,
            actor=deprecator_id,
            action="deprecate_skill",
            resource=skill_id,
            rationale=f"Deprecated all versions of {skill_id}",
        ))
    
    async def get_skill_version(self, skill_id: str, version: int) -> SkillVersion:
        """Retrieve specific skill version."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("""
                SELECT * FROM skill_versions
                WHERE skill_id = $1 AND version = $2
            """, skill_id, version)
        
        if not row:
            raise ValueError(f"Skill {skill_id} v{version} not found")
        
        return self._row_to_skill(row)
    
    async def _get_next_version(self, skill_id: str) -> int:
        """Get next version number for skill."""
        async with self.pool.acquire() as conn:
            max_version = await conn.fetchval(
                "SELECT MAX(version) FROM skill_versions WHERE skill_id = $1",
                skill_id,
            )
        return (max_version + 1) if max_version else 1
    
    def _sign_skill(self, skill: SkillVersion) -> str:
        """Sign skill content with Ed25519."""
        signing_key = self.key_manager.get_signing_key()
        signed = signing_key.sign(skill.content.encode())
        return signed.signature.hex()
    
    def _verify_skill_signature(self, skill: SkillVersion) -> bool:
        """Verify skill signature."""
        import nacl.exceptions
        verify_key = self.key_manager.get_verify_key()
        
        try:
            verify_key.verify(skill.content.encode(), bytes.fromhex(skill.signature))
            return True
        except nacl.exceptions.BadSignatureError:
            return False
    
    def _row_to_skill(self, row) -> SkillVersion:
        """Convert database row to SkillVersion."""
        return SkillVersion(
            skill_id=row['skill_id'],
            version=row['version'],
            content=row['content'],
            created_by=row['created_by'],
            created_at=row['created_at'],
            status=SkillStatus(row['approval_status']),
            approved_by=row['approved_by'],
            approved_at=row['approved_at'],
            rejection_reason=row['rejection_reason'],
            content_hash=row['content_hash'],
            signature=row['signature'],
        )
