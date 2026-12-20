from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, EmailStr

from app.models.user import User
from app.security.auth import get_current_user, require_roles

router = APIRouter(prefix="/users", tags=["Users"])


class UserProfile(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: EmailStr
    role: str
    is_active: bool


@router.get("/me", response_model=UserProfile)
async def get_my_profile(user: User = Depends(get_current_user)):
    return user


@router.get("/admin-check")
async def admin_access_check(user: User = Depends(require_roles("admin"))):
    return {"success": True, "user_id": user.id, "role": user.role}