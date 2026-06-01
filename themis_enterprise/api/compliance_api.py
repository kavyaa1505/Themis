from typing import Any, Dict
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException

from pydantic import BaseModel

from themis_enterprise.api.auth import User, get_admin_user
from themis_enterprise.templates.compliance_exports import soc2_export, hipaa_export, eu_ai_act, gdpr_export

router = APIRouter(
    prefix="/compliance",
    tags=["compliance"],
    dependencies=[Depends(get_admin_user)]
)

class ComplianceExportResponse(BaseModel):
    report_type: str
    generated_at: str
    generated_by: str
    report_data: Dict[str, Any]


@router.post("/export/soc2", response_model=ComplianceExportResponse)
async def export_soc2_report(current_user: User = Depends(get_admin_user)):
    """
    Generate a SOC2 compliance report export.
    """
    # In reality, fetch actual audit logs and system state to pass to the template
    mock_audit_data = {"events": []}
    mock_system_state = {"access_controls": "active"}
    
    report = soc2_export.generate_soc2_report(mock_audit_data, mock_system_state)
    
    return ComplianceExportResponse(
        report_type="SOC2",
        generated_at=datetime.now().isoformat(),
        generated_by=current_user.username,
        report_data=report
    )


@router.post("/export/hipaa", response_model=ComplianceExportResponse)
async def export_hipaa_report(current_user: User = Depends(get_admin_user)):
    """
    Generate a HIPAA compliance report export.
    """
    mock_audit_data = {"events": []}
    mock_system_state = {"encryption": "enabled", "access_logging": "active"}
    
    report = hipaa_export.generate_hipaa_report(mock_audit_data, mock_system_state)
    
    return ComplianceExportResponse(
        report_type="HIPAA",
        generated_at=datetime.now().isoformat(),
        generated_by=current_user.username,
        report_data=report
    )


@router.post("/export/eu-ai-act", response_model=ComplianceExportResponse)
async def export_eu_ai_act_report(current_user: User = Depends(get_admin_user)):
    """
    Generate an EU AI Act (Annex V) compliance report export.
    """
    mock_audit_data = {"events": []}
    mock_model_registry = {"models": []}
    
    report = eu_ai_act.generate_eu_ai_act_report(mock_audit_data, mock_model_registry)
    
    return ComplianceExportResponse(
        report_type="EU_AI_ACT",
        generated_at=datetime.now().isoformat(),
        generated_by=current_user.username,
        report_data=report
    )


@router.post("/export/gdpr", response_model=ComplianceExportResponse)
async def export_gdpr_report(current_user: User = Depends(get_admin_user)):
    """
    Generate a GDPR data processing log export.
    """
    mock_audit_data = {"events": []}
    mock_consent_log = {"consents": []}
    
    report = gdpr_export.generate_gdpr_report(mock_audit_data, mock_consent_log)
    
    return ComplianceExportResponse(
        report_type="GDPR",
        generated_at=datetime.now().isoformat(),
        generated_by=current_user.username,
        report_data=report
    )
