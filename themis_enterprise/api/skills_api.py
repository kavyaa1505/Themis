"""
FastAPI endpoints for skill management and approval workflow.
All endpoints require RBAC permission checks.
"""

from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
from datetime import datetime

from themis_enterprise.api.deps import get_current_user, get_skill_manager, get_rbac
from themis_enterprise.compliance.rbac import Permission

app = FastAPI(title="Themis Enterprise Skills API")

class SkillCreateRequest(BaseModel):
    skill_id: str
    content: str
    auto_submit: bool = True

class SkillApprovalRequest(BaseModel):
    approval_note: str = ""

class SkillRejectionRequest(BaseModel):
    reason: str


@app.post("/api/v1/skills")
async def create_skill(
    req: SkillCreateRequest,
    current_user = Depends(get_current_user),
    skill_manager = Depends(get_skill_manager),
    rbac = Depends(get_rbac),
):
    """Create new skill in DRAFT status."""
    # Check permission
    rbac.require_permission(current_user.user_id, Permission.SKILL_CREATE)
    
    try:
        skill = await skill_manager.create_skill(
            skill_id=req.skill_id,
            content=req.content,
            creator_id=current_user.user_id,
            auto_submit=req.auto_submit,
        )
        return {
            'skill_id': skill.skill_id,
            'version': skill.version,
            'status': skill.status.value,
            'created_at': skill.created_at.isoformat(),
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/skills/{skill_id}/{version}/submit-review")
async def submit_for_review(
    skill_id: str,
    version: int,
    description: str = "",
    current_user = Depends(get_current_user),
    skill_manager = Depends(get_skill_manager),
    rbac = Depends(get_rbac),
):
    """Submit skill for review."""
    rbac.require_permission(current_user.user_id, Permission.SKILL_SUBMIT_REVIEW)
    
    try:
        await skill_manager.submit_for_review(
            skill_id=skill_id,
            version=version,
            submitted_by=current_user.user_id,
            description=description,
        )
        return {'status': 'pending_review', 'skill_id': skill_id, 'version': version}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/skills/{skill_id}/{version}/approve")
async def approve_skill(
    skill_id: str,
    version: int,
    req: SkillApprovalRequest,
    current_user = Depends(get_current_user),
    skill_manager = Depends(get_skill_manager),
    rbac = Depends(get_rbac),
):
    """Approve skill for production use."""
    rbac.require_permission(current_user.user_id, Permission.SKILL_APPROVE)
    
    try:
        await skill_manager.approve_skill(
            skill_id=skill_id,
            version=version,
            approver_id=current_user.user_id,
            approval_note=req.approval_note,
        )
        return {'status': 'approved', 'skill_id': skill_id, 'approved_by': current_user.user_id}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/skills/{skill_id}/{version}/reject")
async def reject_skill(
    skill_id: str,
    version: int,
    req: SkillRejectionRequest,
    current_user = Depends(get_current_user),
    skill_manager = Depends(get_skill_manager),
    rbac = Depends(get_rbac),
):
    """Reject skill and return to creator for revision."""
    rbac.require_permission(current_user.user_id, Permission.SKILL_REJECT)
    
    try:
        await skill_manager.reject_skill(
            skill_id=skill_id,
            version=version,
            rejector_id=current_user.user_id,
            reason=req.reason,
        )
        return {'status': 'rejected', 'skill_id': skill_id, 'reason': req.reason}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
