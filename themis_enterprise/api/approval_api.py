from typing import Dict, List, Optional
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status

from pydantic import BaseModel, Field

from themis_enterprise.api.auth import User, get_current_active_user, get_admin_user

router = APIRouter(
    prefix="/skills",
    tags=["skills", "approvals"],
    dependencies=[Depends(get_current_active_user)]
)

class SkillCreateRequest(BaseModel):
    name: str = Field(..., description="Name of the skill")
    description: str = Field(..., description="Description of what the skill does")
    code: str = Field(..., description="Python code or script for the skill")
    dependencies: List[str] = Field(default_factory=list, description="Required packages or tools")

class SkillResponse(BaseModel):
    skill_id: str
    name: str
    description: str
    status: str
    created_by: str
    created_at: float
    approved_by: Optional[str] = None
    approved_at: Optional[float] = None

class ApprovalRequest(BaseModel):
    comments: Optional[str] = None
    approve: bool = Field(True, description="True to approve, False to reject")


@router.post("", response_model=SkillResponse, status_code=status.HTTP_201_CREATED)
async def create_skill(
    skill: SkillCreateRequest,
    current_user: User = Depends(get_current_active_user)
):
    """
    Submit a new skill for approval.
    """
    # Mock implementation
    return SkillResponse(
        skill_id="sk_789",
        name=skill.name,
        description=skill.description,
        status="pending_approval",
        created_by=current_user.username,
        created_at=datetime.now().timestamp()
    )


@router.post("/{skill_id}/approve", response_model=SkillResponse)
async def approve_skill(
    skill_id: str,
    approval: ApprovalRequest,
    current_user: User = Depends(get_admin_user)
):
    """
    Approve or reject a pending skill. Restricted to admin users.
    """
    # Mock implementation
    new_status = "approved" if approval.approve else "rejected"
    
    return SkillResponse(
        skill_id=skill_id,
        name="Mock Skill",
        description="A mocked skill for demonstration",
        status=new_status,
        created_by="developer_user",
        created_at=datetime.now().timestamp() - 3600,
        approved_by=current_user.username,
        approved_at=datetime.now().timestamp() if approval.approve else None
    )
