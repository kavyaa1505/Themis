"""
Immutable audit log storage.
All writes are append-only. Reads are full-featured (filter, search, verify).
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
from enum import Enum
import json
import hashlib
import uuid
import asyncpg
import nacl.signing
import nacl.exceptions
from themis_enterprise.crypto.key_manager import KeyManager


class EventCategory(str, Enum):
    """Audit event categories."""
    SKILL_LOAD = "skill_load"
    SKILL_EXECUTE = "skill_execute"
    TOOL_CALL = "tool_call"
    APPROVAL_REQUEST = "approval_request"
    APPROVAL_GRANT = "approval_grant"
    APPROVAL_DENY = "approval_deny"
    POLICY_VIOLATION = "policy_violation"
    USER_LOGIN = "user_login"
    USER_LOGOUT = "user_logout"
    CONFIG_CHANGE = "config_change"
    SKILL_SIGN = "skill_sign"
    SKILL_VERIFICATION = "skill_verification"


@dataclass
class AuditEvent:
    """Immutable audit event record."""
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    category: EventCategory = EventCategory.TOOL_CALL
    actor: str = ""
    action: str = ""
    resource: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    result: str = "success"
    rationale: Optional[str] = None
    compliance_check: Optional[str] = None
    regulation: Optional[str] = None
    
    # Crypto fields (set by storage layer)
    content_hash: Optional[str] = None
    parent_hash: Optional[str] = None
    signature: Optional[str] = None
    
    def to_json(self) -> str:
        """Serialize to deterministic JSON (sorted keys for consistent hashing)."""
        payload = {
            'event_id': self.event_id,
            'timestamp': self.timestamp.isoformat(),
            'category': self.category.value,
            'actor': self.actor,
            'action': self.action,
            'resource': self.resource,
            'details': self.details,
            'result': self.result,
            'rationale': self.rationale,
            'compliance_check': self.compliance_check,
            'regulation': self.regulation,
        }
        return json.dumps(payload, sort_keys=True, separators=(',', ':'))
    
    def compute_hash(self) -> str:
        """SHA256 hash of JSON content."""
        return hashlib.sha256(self.to_json().encode()).hexdigest()


class AuditStore:
    """
    PostgreSQL-backed immutable audit log.
    
    Design principles:
    - All writes go through append() method only
    - No UPDATE/DELETE allowed (enforced by triggers)
    - Every event is SHA256 hashed and chained
    - Signatures are Ed25519 (loaded from Vault)
    """
    
    def __init__(self, db_url: str, key_manager: Optional[KeyManager] = None):
        self.db_url = db_url
        self.key_manager = key_manager or KeyManager()
        self.pool: Optional[asyncpg.Pool] = None
    
    async def connect(self):
        """Initialize connection pool."""
        self.pool = await asyncpg.create_pool(self.db_url, min_size=5, max_size=20)
    
    async def disconnect(self):
        """Close connection pool."""
        if self.pool:
            await self.pool.close()
    
    async def append(self, event: AuditEvent) -> str:
        """
        Append event to immutable log.
        
        Returns event_id on success.
        Raises exception if hash collision or signature invalid.
        """
        if not self.pool:
            raise RuntimeError("Not connected to database")
        
        # Step 1: Compute hash
        event.content_hash = event.compute_hash()
        
        # Step 2: Get parent hash and insert in a SERIALIZABLE transaction with advisory lock
        # to prevent the TOCTOU race on the sequence number.
        async with self.pool.acquire() as conn:
            async with conn.transaction(isolation='serializable'):
                # Advisory lock scoped to this transaction — prevents concurrent inserts
                # from reading the same MAX(sequence) and colliding.
                await conn.execute("SELECT pg_advisory_xact_lock(hashtext('audit_log_sequence'))")

                parent = await conn.fetchval(
                    "SELECT content_hash FROM audit_log ORDER BY sequence DESC LIMIT 1"
                )
                event.parent_hash = parent

                # Step 3: Sign event
                event.signature = self._sign_event(event)

                # Step 4: Insert — sequence is assigned via nextval for safety
                try:
                    await conn.execute("""
                        INSERT INTO audit_log (
                            event_id, timestamp, category, actor, action, resource, details,
                            result, rationale, compliance_check, regulation, content_hash,
                            parent_hash, signature, sequence
                        ) VALUES (
                            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                            nextval('audit_log_seq')
                        )
                    """,
                        event.event_id,
                        event.timestamp,
                        event.category.value,
                        event.actor,
                        event.action,
                        event.resource,
                        json.dumps(event.details),
                        event.result,
                        event.rationale,
                        event.compliance_check,
                        event.regulation,
                        event.content_hash,
                        event.parent_hash,
                        event.signature,
                    )
                except asyncpg.UniqueViolationError as e:
                    raise ValueError(f"Hash collision or duplicate event: {e}")
        
        return event.event_id
    
    async def get_by_event_id(self, event_id: str) -> Optional[AuditEvent]:
        """Retrieve single event by ID."""
        if not self.pool:
            raise RuntimeError("Not connected to database")
        
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM audit_log WHERE event_id = $1", event_id
            )
        
        return self._row_to_event(row) if row else None
    
    async def query(
        self,
        actor: Optional[str] = None,
        category: Optional[str] = None,
        resource: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        after_sequence: Optional[int] = None,
    ) -> List[AuditEvent]:
        """Query audit log with filters. Uses keyset pagination via after_sequence."""
        if not self.pool:
            raise RuntimeError("Not connected to database")

        where_clauses = []
        params = []
        param_count = 1

        if after_sequence is not None:
            where_clauses.append(f"sequence > ${param_count}")
            params.append(after_sequence)
            param_count += 1
        if actor:
            where_clauses.append(f"actor = ${param_count}")
            params.append(actor)
            param_count += 1
        if category:
            where_clauses.append(f"category = ${param_count}")
            params.append(category)
            param_count += 1
        if resource:
            where_clauses.append(f"resource = ${param_count}")
            params.append(resource)
            param_count += 1
        if start_time:
            where_clauses.append(f"timestamp >= ${param_count}")
            params.append(start_time)
            param_count += 1
        if end_time:
            where_clauses.append(f"timestamp <= ${param_count}")
            params.append(end_time)
            param_count += 1

        where_sql = " AND ".join(where_clauses) if where_clauses else "1=1"

        query = f"""
            SELECT * FROM audit_log
            WHERE {where_sql}
            ORDER BY sequence ASC
            LIMIT ${param_count}
        """
        params.append(limit)

        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, *params)

        return [self._row_to_event(row) for row in rows if row]
    
    async def verify_chain(self) -> tuple[bool, str]:
        """
        Verify cryptographic integrity of entire audit log.
        
        Checks:
        1. Each event's content_hash matches recomputed hash
        2. Each event's parent_hash matches previous event's content_hash
        3. Each event's signature is valid
        
        Returns (is_valid, error_message)
        """
        if not self.pool:
            raise RuntimeError("Not connected to database")
        
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM audit_log ORDER BY sequence ASC"
            )
        
        prev_hash = None
        
        for idx, row in enumerate(rows):
            event = self._row_to_event(row)
            
            # Check 1: Content hash
            recomputed = event.compute_hash()
            if recomputed != event.content_hash:
                return False, f"Event {idx}: content hash mismatch"
            
            # Check 2: Parent hash chain
            if idx > 0 and event.parent_hash != prev_hash:
                return False, f"Event {idx}: chain broken (parent hash mismatch)"
            
            # Check 3: Signature
            if not self._verify_signature(event):
                return False, f"Event {idx}: signature invalid"
            
            prev_hash = event.content_hash
        
        return True, ""
    
    def _sign_event(self, event: AuditEvent) -> str:
        """Sign event with Ed25519."""
        signing_key = self.key_manager.get_signing_key()
        signed = signing_key.sign(event.to_json().encode())
        return signed.signature.hex()
    
    def _verify_signature(self, event: AuditEvent) -> bool:
        """Verify Ed25519 signature."""
        verify_key = self.key_manager.get_verify_key()
        
        try:
            verify_key.verify(event.to_json().encode(), bytes.fromhex(event.signature))
            return True
        except nacl.exceptions.BadSignatureError:
            return False
    
    def _row_to_event(self, row) -> AuditEvent:
        """Convert database row to AuditEvent."""
        return AuditEvent(
            event_id=row['event_id'],
            timestamp=row['timestamp'],
            category=EventCategory(row['category']),
            actor=row['actor'],
            action=row['action'],
            resource=row['resource'],
            details=json.loads(row['details']) if isinstance(row['details'], str) else row['details'] or {},
            result=row['result'],
            rationale=row['rationale'],
            compliance_check=row['compliance_check'],
            regulation=row['regulation'],
            content_hash=row['content_hash'],
            parent_hash=row['parent_hash'],
            signature=row['signature'],
        )
