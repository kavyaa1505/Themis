"""
PostgreSQL Backend Adapter for the Audit Log.
Maintains the same interface as ImmutableAuditLog for production deployments.
"""
import json
import hashlib
import logging
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import DictCursor
import nacl.signing
import nacl.encoding
import nacl.exceptions

from themis_enterprise.storage.immutable_log import AuditEvent

logger = logging.getLogger(__name__)

class PostgresAuditLog:
    """
    Immutable Audit Log storing events in PostgreSQL.
    Maintains a cryptographic hash chain and Ed25519 signatures.
    """
    def __init__(self, dsn: str, signing_key_hex: str):
        """
        Initialize the Postgres DB connection.
        :param dsn: Data Source Name (e.g., 'dbname=audit user=postgres password=secret host=localhost')
        :param signing_key_hex: Ed25519 signing key in hex format.
        """
        self.dsn = dsn
        self.signing_key = nacl.signing.SigningKey(
            signing_key_hex, encoder=nacl.encoding.HexEncoder
        )
        self.verify_key = self.signing_key.verify_key
        self._init_db()

    def _get_connection(self):
        return psycopg2.connect(self.dsn)

    def _init_db(self) -> None:
        """Initialize the database schema."""
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id SERIAL PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        category TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        action TEXT NOT NULL,
                        payload JSONB NOT NULL,
                        parent_hash TEXT NOT NULL,
                        event_hash TEXT NOT NULL,
                        signature TEXT NOT NULL
                    )
                """)
                # In PostgreSQL, we can use a trigger to prevent UPDATE/DELETE
                cursor.execute("""
                    CREATE OR REPLACE FUNCTION prevent_audit_modifications()
                    RETURNS trigger AS $$
                    BEGIN
                        RAISE EXCEPTION 'Modifications to audit_events are not allowed';
                    END;
                    $$ LANGUAGE plpgsql;
                """)
                
                # Check if triggers exist before creating them
                cursor.execute("""
                    DO $$
                    BEGIN
                        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'prevent_update_audit_events') THEN
                            CREATE TRIGGER prevent_update_audit_events
                            BEFORE UPDATE ON audit_events
                            FOR EACH ROW EXECUTE FUNCTION prevent_audit_modifications();
                        END IF;
                        
                        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'prevent_delete_audit_events') THEN
                            CREATE TRIGGER prevent_delete_audit_events
                            BEFORE DELETE ON audit_events
                            FOR EACH ROW EXECUTE FUNCTION prevent_audit_modifications();
                        END IF;
                    END
                    $$;
                """)
            conn.commit()

    def _get_last_hash(self) -> str:
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1")
                row = cursor.fetchone()
                return row[0] if row else "0" * 64

    def append_event(self, actor: str, category: str, resource: str, action: str, payload: Dict[str, Any]) -> AuditEvent:
        """Append a new event to the immutable log."""
        timestamp = datetime.now(timezone.utc).isoformat()
        # Sort keys to ensure deterministic representation for hashing
        payload_str = json.dumps(payload, sort_keys=True)
        parent_hash = self._get_last_hash()
        
        # Calculate event hash
        hash_data = f"{timestamp}|{actor}|{category}|{resource}|{action}|{payload_str}|{parent_hash}"
        event_hash = hashlib.sha256(hash_data.encode('utf-8')).hexdigest()
        
        # Sign the event hash
        signature = self.signing_key.sign(event_hash.encode('utf-8')).signature.hex()
        
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    INSERT INTO audit_events 
                    (timestamp, actor, category, resource, action, payload, parent_hash, event_hash, signature)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (timestamp, actor, category, resource, action, payload_str, parent_hash, event_hash, signature))
                event_id = cursor.fetchone()[0]
            conn.commit()
            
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
        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=DictCursor) as cursor:
                cursor.execute("SELECT * FROM audit_events ORDER BY id ASC")
                
                expected_parent = "0" * 64
                for row in cursor:
                    if row['parent_hash'] != expected_parent:
                        logger.error(f"Chain broken at event {row['id']}: Invalid parent hash.")
                        return False
                    
                    # Convert JSONB payload back to sorted string for hash validation
                    payload_str = json.dumps(row['payload'], sort_keys=True)
                    hash_data = f"{row['timestamp']}|{row['actor']}|{row['category']}|{row['resource']}|{row['action']}|{payload_str}|{row['parent_hash']}"
                    computed_hash = hashlib.sha256(hash_data.encode('utf-8')).hexdigest()
                    
                    if computed_hash != row['event_hash']:
                        logger.error(f"Data corruption at event {row['id']}: Hash mismatch.")
                        return False
                    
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
            query_parts.append("AND actor = %s")
            params.append(actor)
        if category:
            query_parts.append("AND category = %s")
            params.append(category)
        if resource:
            query_parts.append("AND resource = %s")
            params.append(resource)
        if start_time:
            query_parts.append("AND timestamp >= %s")
            params.append(start_time)
        if end_time:
            query_parts.append("AND timestamp <= %s")
            params.append(end_time)
            
        query_parts.append("ORDER BY id DESC LIMIT %s OFFSET %s")
        params.extend([limit, offset])
        
        results = []
        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=DictCursor) as cursor:
                cursor.execute(" ".join(query_parts), tuple(params))
                for row in cursor:
                    results.append(AuditEvent(
                        id=row['id'],
                        timestamp=row['timestamp'],
                        actor=row['actor'],
                        category=row['category'],
                        resource=row['resource'],
                        action=row['action'],
                        payload=row['payload'],
                        parent_hash=row['parent_hash'],
                        event_hash=row['event_hash'],
                        signature=row['signature']
                    ))
        return results
