import asyncio
import logging
from typing import Callable, Awaitable, Dict, Set, Optional
from collections import defaultdict

from themis_enterprise.core.audit_log import AuditEvent, EventCategory

# Event listeners must be async functions that take an AuditEvent as input
EventListener = Callable[[AuditEvent], Awaitable[None]]

logger = logging.getLogger(__name__)

class EventDispatcher:
    """
    Pub/Sub event system for dispatching real-time audit events.
    Supports asynchronous event listeners for compliance checks and logging.
    """
    def __init__(self) -> None:
        # Listeners subscribed to specific categories
        self._listeners: Dict[EventCategory, Set[EventListener]] = defaultdict(set)
        # Listeners subscribed to all events
        self._global_listeners: Set[EventListener] = set()

    def subscribe(self, listener: EventListener, category: Optional[EventCategory] = None) -> None:
        """
        Subscribe an async listener to an event category, or all categories if None.
        """
        if category:
            self._listeners[category].add(listener)
        else:
            self._global_listeners.add(listener)

    def unsubscribe(self, listener: EventListener, category: Optional[EventCategory] = None) -> None:
        """
        Unsubscribe a listener from a category or global events.
        """
        if category:
            if listener in self._listeners[category]:
                self._listeners[category].remove(listener)
        else:
            if listener in self._global_listeners:
                self._global_listeners.remove(listener)

    async def publish(self, event: AuditEvent) -> None:
        """
        Publish an event concurrently to all relevant listeners.
        Exceptions raised by listeners are caught and logged so they don't block
        the main execution flow or other listeners.
        """
        # Determine which listeners need to be notified
        listeners_to_call = set(self._global_listeners)
        listeners_to_call.update(self._listeners.get(event.category, set()))

        if not listeners_to_call:
            return

        # Execute listeners concurrently
        tasks = [
            asyncio.create_task(self._safe_execute_listener(listener, event))
            for listener in listeners_to_call
        ]
        
        # Wait for all listeners to finish
        await asyncio.gather(*tasks)

    async def _safe_execute_listener(self, listener: EventListener, event: AuditEvent) -> None:
        """
        Wrapper to ensure individual listener errors do not crash the publisher.
        """
        try:
            await listener(event)
        except Exception as e:
            # In a real enterprise system, listener failures for critical audit hooks 
            # might need to trigger a fail-secure fallback or alert.
            logger.error(f"Event listener failed to process event {event.id}: {e}", exc_info=True)
