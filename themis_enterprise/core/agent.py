from typing import Any, Dict, Optional
import logging

from themis_enterprise.core.audit_log import AuditEvent, EventCategory
from themis_enterprise.core.event_dispatcher import EventDispatcher

logger = logging.getLogger(__name__)

class RBACException(Exception):
    """Raised when an action violates the Role-Based Access Control policies."""
    pass

class ThemisEnterpriseAgent:
    """
    Enhanced enterprise agent implementation with mandatory audit logging
    and Role-Based Access Control (RBAC) hooks on all critical actions.
    """
    def __init__(
        self, 
        actor_id: str, 
        event_dispatcher: EventDispatcher,
        rbac_provider: Any = None
    ) -> None:
        self.actor_id = actor_id
        self.event_dispatcher = event_dispatcher
        self.rbac_provider = rbac_provider
        self._last_event_hash: Optional[str] = None

    async def _emit_audit_event(
        self, 
        category: EventCategory, 
        action: str, 
        target: str, 
        details: Dict[str, Any]
    ) -> AuditEvent:
        """Internal helper to construct, chain, and emit an audit event."""
        event = AuditEvent(
            category=category,
            actor=self.actor_id,
            target=target,
            action=action,
            details=details,
            previous_hash=self._last_event_hash
        )
        self._last_event_hash = event.compute_hash()
        
        await self.event_dispatcher.publish(event)
        return event

    def _check_rbac(self, action: str, target: str) -> bool:
        """
        Check if the actor has permission to perform the action on the target.
        """
        if self.rbac_provider is None:
            # If no provider is given, log a warning but allow for development.
            # In production, this should fail secure (return False).
            logger.warning("No RBAC provider configured. Defaulting to allow.")
            return True
            
        if hasattr(self.rbac_provider, 'is_allowed'):
            return self.rbac_provider.is_allowed(self.actor_id, action, target)
        
        return False

    async def _enforce_rbac_or_raise(self, action: str, target: str, category: EventCategory) -> None:
        """Verify permissions before execution or emit policy violation."""
        if not self._check_rbac(action, target):
            await self._emit_audit_event(
                category=EventCategory.POLICY_VIOLATION,
                action=action,
                target=target,
                details={"reason": "RBAC check failed", "attempted_action": action}
            )
            raise RBACException(f"Actor {self.actor_id} is not authorized to {action} on {target}")

    async def execute_skill(self, skill_name: str, *args: Any, **kwargs: Any) -> Any:
        """
        Execute a skill securely, wrapping the execution with pre- and post- audit events.
        """
        await self._enforce_rbac_or_raise("execute", skill_name, EventCategory.SKILL_EXECUTE)

        await self._emit_audit_event(
            category=EventCategory.SKILL_EXECUTE,
            action="pre_execute",
            target=skill_name,
            details={"args": args, "kwargs": kwargs, "status": "started"}
        )

        try:
            # Placeholder for actual skill execution routing
            # result = await skill_engine.run(skill_name, *args, **kwargs)
            result = f"Mock execution of skill: {skill_name}"
            
            await self._emit_audit_event(
                category=EventCategory.SKILL_EXECUTE,
                action="post_execute",
                target=skill_name,
                details={"status": "success"} 
                # Note: Returning raw result inside the event may leak sensitive data. 
                # Either omit or hash it in a real implementation.
            )
            return result
            
        except Exception as e:
            await self._emit_audit_event(
                category=EventCategory.SKILL_EXECUTE,
                action="post_execute",
                target=skill_name,
                details={"status": "failed", "error": str(e)}
            )
            raise

    async def call_tool(self, tool_name: str, *args: Any, **kwargs: Any) -> Any:
        """
        Execute a tool call securely with proper audit logging and access control.
        """
        await self._enforce_rbac_or_raise("call", tool_name, EventCategory.TOOL_CALL)

        await self._emit_audit_event(
            category=EventCategory.TOOL_CALL,
            action="invoke",
            target=tool_name,
            details={"args": args, "kwargs": kwargs}
        )

        # Placeholder for tool execution logic
        return f"Mock execution of tool: {tool_name}"
