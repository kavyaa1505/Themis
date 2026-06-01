import json
import hashlib
import uuid
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Optional
from datetime import datetime, timezone

class EventCategory(str, Enum):
    """Categories of audit events within the Themis Enterprise system."""
    SKILL_LOAD = "SKILL_LOAD"
    SKILL_EXECUTE = "SKILL_EXECUTE"
    TOOL_CALL = "TOOL_CALL"
    APPROVAL_REQUEST = "APPROVAL_REQUEST"
    APPROVAL_GRANT = "APPROVAL_GRANT"
    APPROVAL_DENY = "APPROVAL_DENY"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    USER_LOGIN = "USER_LOGIN"
    USER_LOGOUT = "USER_LOGOUT"
    CONFIG_CHANGE = "CONFIG_CHANGE"
    SKILL_SIGN = "SKILL_SIGN"
    SKILL_VERIFICATION = "SKILL_VERIFICATION"

class DatetimeEncoder(json.JSONEncoder):
    """Custom JSON Encoder to handle datetimes, UUIDs, and Enums."""
    def default(self, obj: Any) -> Any:
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, uuid.UUID):
            return str(obj)
        if isinstance(obj, Enum):
            return obj.value
        return super().default(obj)

@dataclass(frozen=True)
class AuditEvent:
    """
    Cryptographically verifiable audit event.
    Must be immutable to ensure integrity before and after hashing/signing.
    """
    category: EventCategory
    actor: str
    target: str
    action: str
    details: Dict[str, Any] = field(default_factory=dict)
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    previous_hash: Optional[str] = None
    signature: Optional[str] = None

    def to_json(self) -> str:
        """
        Serialize the event to JSON deterministically.
        Keys are sorted to ensure the same object always yields the same JSON string.
        """
        data = asdict(self)
        return json.dumps(data, sort_keys=True, cls=DatetimeEncoder)

    def compute_hash(self) -> str:
        """
        Compute the SHA-256 hash of the deterministic JSON representation.
        The signature is excluded from the hash calculation so the hash can be signed.
        """
        data = asdict(self)
        # Exclude signature from hashing to allow signing the hash
        if 'signature' in data:
            data['signature'] = None
            
        json_str = json.dumps(data, sort_keys=True, cls=DatetimeEncoder)
        return hashlib.sha256(json_str.encode('utf-8')).hexdigest()
