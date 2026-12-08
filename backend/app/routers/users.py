from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.dependencies import get_current_user
from app.models import User
from app.schemas import UserProfileUpdate, UserResponse
from app.utils.domain_validator import DomainValidationError, validate_dkim_selector

router = APIRouter(prefix="/api/user", tags=["User Profile"])


@router.get("/profile", response_model=UserResponse)
def get_profile(current_user: User = Depends(get_current_user)):
    return UserResponse.model_validate(current_user)


@router.put("/profile", response_model=UserResponse)
def update_profile(
    payload: UserProfileUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if payload.name is not None:
        current_user.name = payload.name.strip()
    if payload.default_dkim_selector is not None:
        try:
            current_user.default_dkim_selector = validate_dkim_selector(payload.default_dkim_selector) or ""
        except DomainValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    if payload.default_timeout_seconds is not None:
        current_user.default_timeout_seconds = payload.default_timeout_seconds
    if payload.include_info_in_reports is not None:
        current_user.include_info_in_reports = payload.include_info_in_reports
    if payload.report_format_preference is not None:
        current_user.report_format_preference = payload.report_format_preference
    if payload.theme_preference is not None:
        current_user.theme_preference = payload.theme_preference

    db.commit()
    db.refresh(current_user)
    return UserResponse.model_validate(current_user)
