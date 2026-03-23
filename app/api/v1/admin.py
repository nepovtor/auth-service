from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps.auth import require_admin
from app.api.deps.db import get_db
from app.db.models.audit_log import AuditLog
from app.db.models.role import Role
from app.db.models.user import User
from app.schemas.user import ChangeRoleRequest

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get("/users")
async def list_users(
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.scalars(select(User).options(selectinload(User.role)).order_by(User.created_at.desc()))
    users = result.all()
    return [
        {
            "id": str(user.id),
            "email": user.email,
            "username": user.username,
            "role": user.role.name if user.role else None,
            "is_active": user.is_active,
            "created_at": user.created_at,
        }
        for user in users
    ]


@router.patch("/users/{user_id}/role")
async def change_role(
    user_id: UUID,
    payload: ChangeRoleRequest,
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    user = await db.scalar(select(User).options(selectinload(User.role)).where(User.id == user_id))
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    role = await db.scalar(select(Role).where(Role.name == payload.role))
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    user.role = role
    await db.commit()
    await db.refresh(user)
    return {"message": f"Role changed to {role.name}"}


@router.patch("/users/{user_id}/activate")
async def toggle_active(
    user_id: UUID,
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    user = await db.scalar(select(User).where(User.id == user_id))
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.is_active = not user.is_active
    await db.commit()
    status_text = "activated" if user.is_active else "deactivated"
    return {"message": f"User {status_text}"}


@router.get("/audit-logs")
async def audit_logs(
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(100))
    logs = result.all()
    return [
        {
            "id": str(log.id),
            "user_id": str(log.user_id) if log.user_id else None,
            "action": log.action,
            "status": log.status,
            "ip_address": log.ip_address,
            "user_agent": log.user_agent,
            "details": log.details,
            "created_at": log.created_at,
        }
        for log in logs
    ]
