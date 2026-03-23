from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, EmailStr


class UserResponse(BaseModel):
    id: UUID
    email: EmailStr
    username: str
    is_active: bool
    is_verified: bool
    role: str
    created_at: datetime


class UpdateMeRequest(BaseModel):
    username: str | None = None


class ChangeRoleRequest(BaseModel):
    role: str
