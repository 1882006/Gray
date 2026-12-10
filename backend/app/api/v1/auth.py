from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.security import (
    create_token,
    decode_token,
    get_current_user,
    hash_password,
    verify_password,
)
from app.models.models import User
from app.schemas.schemas import (
    LoginRequest,
    RefreshRequest,
    TokenResponse,
    UserCreate,
    UserOut,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.get("/bootstrap-status")
def bootstrap_status(db: Session = Depends(get_db)):
    user_count = db.query(User).count()
    return {"initialized": user_count > 0}


@router.post("/bootstrap", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def bootstrap_admin(payload: UserCreate, request: Request, db: Session = Depends(get_db)):
    """Create initial admin account ONLY when zero users exist in the database."""
    if db.query(User).count() > 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Platform already initialized. Use /auth/login or ask an admin to create accounts.",
        )
    user = User(
        email=payload.email,
        full_name=payload.full_name,
        role="admin",
        hashed_password=hash_password(payload.password),
        is_active=True,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(db, action="auth.bootstrap_admin", resource_type="user", resource_id=str(user.id), user=user, request=request)
    return TokenResponse(
        access_token=create_token(str(user.id), user.role, "access"),
        refresh_token=create_token(str(user.id), user.role, "refresh"),
        user=UserOut.model_validate(user),
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        record_audit(
            db,
            action="auth.login_failed",
            resource_type="user",
            actor_email=payload.email,
            status="denied",
            request=request,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is deactivated")

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    record_audit(db, action="auth.login", resource_type="user", resource_id=str(user.id), user=user, request=request)

    return TokenResponse(
        access_token=create_token(str(user.id), user.role, "access"),
        refresh_token=create_token(str(user.id), user.role, "refresh"),
        user=UserOut.model_validate(user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_token(payload: RefreshRequest, db: Session = Depends(get_db)):
    decoded = decode_token(payload.refresh_token)
    if decoded.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")
    user = db.query(User).filter(User.id == int(decoded["sub"])).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Inactive or missing user")
    return TokenResponse(
        access_token=create_token(str(user.id), user.role, "access"),
        refresh_token=create_token(str(user.id), user.role, "refresh"),
        user=UserOut.model_validate(user),
    )


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user
