"""Audit log query and compliance export endpoints."""

from fastapi import APIRouter, HTTPException, Depends, Query
from datetime import datetime
from typing import Optional

from themis_enterprise.api.deps import get_current_user, get_audit_store, get_rbac
from themis_enterprise.compliance.rbac import Permission

router = APIRouter()

@router.get("/api/v1/audit/events")
async def query_audit_events(
    actor: Optional[str] = None,
    category: Optional[str] = None,
    resource: Optional[str] = None,
    start_time: Optional[str] = Query(None),
    end_time: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    after_sequence: Optional[int] = Query(None, description="Return events with sequence > this value (keyset pagination)"),
    current_user = Depends(get_current_user),
    audit_store = Depends(get_audit_store),
    rbac = Depends(get_rbac),
):
    """Query audit log (requires AUDIT_READ permission). Use after_sequence for pagination."""
    rbac.require_permission(current_user.user_id, Permission.AUDIT_READ)

    start = datetime.fromisoformat(start_time) if start_time else None
    end = datetime.fromisoformat(end_time) if end_time else None

    try:
        events = await audit_store.query(
            actor=actor,
            category=category,
            resource=resource,
            start_time=start,
            end_time=end,
            limit=limit,
            after_sequence=after_sequence,
        )

        return {
            'count': len(events),
            'limit': limit,
            'after_sequence': after_sequence,
            'events': [
                {
                    'event_id': e.event_id,
                    'timestamp': e.timestamp.isoformat(),
                    'category': e.category.value,
                    'actor': e.actor,
                    'action': e.action,
                    'resource': e.resource,
                    'result': e.result,
                    'compliance_check': e.compliance_check,
                }
                for e in events
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/api/v1/audit/export/soc2")
async def export_soc2_report(
    period_start: str,
    period_end: str,
    current_user = Depends(get_current_user),
    audit_store = Depends(get_audit_store),
    rbac = Depends(get_rbac),
):
    """Export SOC2 Type II compliance report (requires AUDIT_EXPORT)."""
    rbac.require_permission(current_user.user_id, Permission.AUDIT_EXPORT)

    from themis_enterprise.compliance.exporters import SOC2TypeIIExporter

    try:
        start = datetime.fromisoformat(period_start)
        end = datetime.fromisoformat(period_end)

        exporter = SOC2TypeIIExporter(audit_store)
        report = await exporter.export_report(start, end)

        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/api/v1/audit/export/hipaa")
async def export_hipaa_report(
    period_start: str,
    period_end: str,
    current_user = Depends(get_current_user),
    audit_store = Depends(get_audit_store),
    rbac = Depends(get_rbac),
):
    """Export HIPAA compliance report."""
    rbac.require_permission(current_user.user_id, Permission.AUDIT_EXPORT)

    from themis_enterprise.compliance.exporters import HIPAAExporter

    try:
        start = datetime.fromisoformat(period_start)
        end = datetime.fromisoformat(period_end)

        exporter = HIPAAExporter(audit_store)
        report = await exporter.export_report(start, end)

        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/api/v1/audit/verify-chain")
async def verify_audit_chain(
    current_user = Depends(get_current_user),
    audit_store = Depends(get_audit_store),
    rbac = Depends(get_rbac),
):
    """Verify cryptographic integrity of audit log."""
    rbac.require_permission(current_user.user_id, Permission.AUDIT_READ)

    is_valid, error_msg = await audit_store.verify_chain()

    return {
        'valid': is_valid,
        'error': error_msg if error_msg else None,
    }


