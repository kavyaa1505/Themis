"""
Immutable Audit Log backed by SQLite WAL mode.
Provides a cryptographic hash chain and Ed25519 signatures for append-only logs.
"""
import sqlite3
import json
import hashlib
import logging
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
from dataclasses import dataclass
import nacl.signing
import nacl.encoding
import nacl.exceptions

logger = logging.getLogger(__name__)

@dataclass(frozen=True)
class AuditEvent:
    id: int
    timestamp: str
    actor: str
    category: str
    resource: str
    action: str
    payload: Dict[str, Any]
    parent_hash: str
    event_hash: str
    signature: str


class ImmutableAuditLog:
    """
    Immutable Audit Log storing events in SQLite with WAL mode.
    Maintains a cryptographic hash chain and Ed25519 signatures to prevent tampering.
    """
    def __init__(self, db_path: str, signing_key_hex: str):
        self.db_path = db_path
        # Setup Ed25519 signing key
        self.signing_key = nacl.signing.SigningKey(
            signing_key_hex, encoder=nacl.encoding.HexEncoder
        )
        self.verify_key = self.signing_key.verify_key
        self._init_db()

    def _init_db(self) -> None:
        """Initialize the database schema and WAL mode."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            # Enforce append-only logic using triggers
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    category TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    action TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    parent_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    signature TEXT NOT NULL
                )
            """)
            
            # Triggers to prevent UPDATE and DELETE
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS prevent_update_audit_events
                BEFORE UPDATE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Updates are not allowed on audit_events');
                END;
            """)
            
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS prevent_delete_audit_events
                BEFORE DELETE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Deletions are not allowed on audit_events');
                END;
            """)

    def _get_last_hash(self) -> str:
        """Retrieve the hash of the most recent event, or the genesis hash."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1")
            row = cursor.fetchone()
            return row[0] if row else "0" * 64

    def append_event(self, actor: str, category: str, resource: str, action: str, payload: Dict[str, Any]) -> AuditEvent:
        """Append a new event to the immutable log."""
        timestamp = datetime.now(timezone.utc).isoformat()
        payload_str = json.dumps(payload, sort_keys=True)
        parent_hash = self._get_last_hash()
        
        # Calculate event hash
        hash_data = f"{timestamp}|{actor}|{category}|{resource}|{action}|{payload_str}|{parent_hash}"
        event_hash = hashlib.sha256(hash_data.encode('utf-8')).hexdigest()
        
        # Sign the event hash
        signature = self.signing_key.sign(event_hash.encode('utf-8')).signature.hex()
        
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                INSERT INTO audit_events 
                (timestamp, actor, category, resource, action, payload, parent_hash, event_hash, signature)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (timestamp, actor, category, resource, action, payload_str, parent_hash, event_hash, signature))
            event_id = cursor.lastrowid
            
        return AuditEvent(
            id=event_id,
            timestamp=timestamp,
            actor=actor,
            category=category,
            resource=resource,
            action=action,
            payload=payload,
            parent_hash=parent_hash,
            event_hash=event_hash,
            signature=signature
        )

    def verify_chain(self) -> bool:
        """Validate the entire cryptographic hash chain and signatures."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("SELECT * FROM audit_events ORDER BY id ASC")
            
            expected_parent = "0" * 64
            for row in cursor:
                # 1. Verify parent hash links
                if row['parent_hash'] != expected_parent:
                    logger.error(f"Chain broken at event {row['id']}: Invalid parent hash.")
                    return False
                
                # 2. Verify event hash computation
                hash_data = f"{row['timestamp']}|{row['actor']}|{row['category']}|{row['resource']}|{row['action']}|{row['payload']}|{row['parent_hash']}"
                computed_hash = hashlib.sha256(hash_data.encode('utf-8')).hexdigest()
                if computed_hash != row['event_hash']:
                    logger.error(f"Data corruption at event {row['id']}: Hash mismatch.")
                    return False
                
                # 3. Verify digital signature
                try:
                    self.verify_key.verify(
                        row['event_hash'].encode('utf-8'), 
                        bytes.fromhex(row['signature'])
                    )
                except nacl.exceptions.BadSignatureError:
                    logger.error(f"Signature verification failed at event {row['id']}.")
                    return False
                
                expected_parent = computed_hash
                
        return True

    def query(self, 
              actor: Optional[str] = None, 
              category: Optional[str] = None, 
              resource: Optional[str] = None,
              start_time: Optional[str] = None,
              end_time: Optional[str] = None,
              limit: int = 100,
              offset: int = 0) -> List[AuditEvent]:
        """Query events with filtering."""
        query_parts = ["SELECT * FROM audit_events WHERE 1=1"]
        params = []
        
        if actor:
            query_parts.append("AND actor = ?")
            params.append(actor)
        if category:
            query_parts.append("AND category = ?")
            params.append(category)
        if resource:
            query_parts.append("AND resource = ?")
            params.append(resource)
        if start_time:
            query_parts.append("AND timestamp >= ?")
            params.append(start_time)
        if end_time:
            query_parts.append("AND timestamp <= ?")
            params.append(end_time)
            
        query_parts.append("ORDER BY id DESC LIMIT ? OFFSET ?")
        params.extend([limit, offset])
        
        results = []
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(" ".join(query_parts), params)
            for row in cursor:
                results.append(AuditEvent(
                    id=row['id'],
                    timestamp=row['timestamp'],
                    actor=row['actor'],
                    category=row['category'],
                    resource=row['resource'],
                    action=row['action'],
                    payload=json.loads(row['payload']),
                    parent_hash=row['parent_hash'],
                    event_hash=row['event_hash'],
                    signature=row['signature']
                ))
        return results
