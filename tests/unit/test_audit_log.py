import pytest
from datetime import datetime
from themis_enterprise.core.audit_log import AuditEvent, EventCategory

def test_audit_event_creation():
    event = AuditEvent(
        category=EventCategory.TOOL_CALL,
        actor="user-123",
        action="execute_tool",
        target="tool-abc",
        details={"arg": "val", "result": "success", "rationale": "needed to do this"}
    )
    
    assert event.actor == "user-123"
    assert event.category == EventCategory.TOOL_CALL
    assert isinstance(event.timestamp, datetime)

def test_audit_event_hash():
    event = AuditEvent(
        category=EventCategory.TOOL_CALL,
        actor="user-123",
        action="execute_tool",
        target="tool-abc",
        details={"arg": "val", "result": "success", "rationale": "needed to do this"}
    )
    
    hash1 = event.compute_hash()
    hash2 = event.compute_hash()
    assert hash1 == hash2

def test_audit_event_serialization():
    event = AuditEvent(
        category=EventCategory.TOOL_CALL,
        actor="user-123",
        action="execute_tool",
        target="tool-abc"
    )
    
    json_str = event.to_json()
    assert "user-123" in json_str
    assert "tool-abc" in json_str
