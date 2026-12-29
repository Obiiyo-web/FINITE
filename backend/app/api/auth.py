from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.core.config import settings
from app.core.database import get_db
from app.api.dependencies import current_identity
from app.core.security import hash_password, verify_password, create_access_token, new_secret, hash_secret
from app.models.entities import Organization, User, Membership, RefreshSession, SupabaseIdentity
from app.services.supabase_auth import verify_supabase_google_token
from pydantic import BaseModel, EmailStr, Field

router = APIRouter(prefix="/auth", tags=["authentication"])
class RegisterIn(BaseModel):
    organization_name: str = Field(min_length=2, max_length=160)
    full_name: str = Field(min_length=2, max_length=160)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
class LoginIn(BaseModel):
    email: EmailStr
    password: str
    organization_id: str | None = None
class RefreshIn(BaseModel): refresh_token: str
class SupabaseLoginIn(BaseModel):
    access_token: str
    organization_name: str = Field(default="My Workspace", min_length=2, max_length=160)
    organization_id: str | None = None

def token_pair(db, user, org_id):
    refresh = new_secret()
    db.add(RefreshSession(user_id=user.id, organization_id=org_id, token_hash=hash_secret(refresh),
        expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_days)))
    db.commit()
    return {"access_token": create_access_token(user_id=user.id, organization_id=org_id),
            "refresh_token": refresh, "token_type": "bearer", "expires_in": settings.access_token_minutes * 60}

@router.post("/register", status_code=201)
def register(body: RegisterIn, db: Session = Depends(get_db)):
    if db.query(User).count(): raise HTTPException(403, "Bootstrap registration is closed")
    if db.query(User).filter(func.lower(User.email) == body.email.lower()).first(): raise HTTPException(409, "Email already registered")
    if not (any(c.isupper() for c in body.password) and any(c.islower() for c in body.password) and any(c.isdigit() for c in body.password) and any(not c.isalnum() for c in body.password)):
        raise HTTPException(400, "Password must include uppercase, lowercase, number and symbol")
    org = Organization(name=body.organization_name)
    user = User(email=body.email.lower(), full_name=body.full_name, password_hash=hash_password(body.password))
    db.add_all([org, user]); db.flush(); db.add(Membership(user_id=user.id, organization_id=org.id, role="owner")); db.commit(); db.refresh(user)
    return token_pair(db, user, org.id)

@router.post("/supabase/google", status_code=200)
def supabase_google(body: SupabaseLoginIn, db: Session = Depends(get_db)):
    verified = verify_supabase_google_token(body.access_token)
    supabase_user_id = verified["id"]
    email = verified["email"].lower()

    identity = db.query(SupabaseIdentity).filter_by(supabase_user_id=supabase_user_id).first()
    if identity:
        user = db.get(User, identity.user_id)
        if not user:
            raise HTTPException(401, "Linked workspace account is unavailable")
        memberships = db.query(Membership).filter_by(user_id=user.id).all()
        membership = next((item for item in memberships if item.organization_id == body.organization_id), None) if body.organization_id else (memberships[0] if len(memberships) == 1 else None)
        if not membership:
            if body.organization_id or not memberships:
                raise HTTPException(401, "Linked workspace account is unavailable")
            raise HTTPException(400, "A valid organisation_id is required for this account")
    else:
        user = db.query(User).filter(func.lower(User.email) == email).first()
        if user:
            raise HTTPException(409, "This email already has a workspace account. Sign in there and explicitly link Google.")
        org = Organization(name=body.organization_name)
        user = User(email=email, full_name=verified["full_name"], password_hash=hash_password(new_secret()))
        db.add_all([org, user]); db.flush()
        membership = Membership(user_id=user.id, organization_id=org.id, role="owner")
        db.add(membership)
        db.add(SupabaseIdentity(supabase_user_id=supabase_user_id, user_id=user.id, email=email, provider="google"))

    if not user.is_active:
        raise HTTPException(401, "Account inactive")
    db.commit()
    return token_pair(db, user, membership.organization_id)

@router.post("/supabase/google/link", status_code=200)
def link_supabase_google(body: SupabaseLoginIn, identity=Depends(current_identity), db: Session = Depends(get_db)):
    verified = verify_supabase_google_token(body.access_token)
    if verified["email"].lower() != identity["user"].email.lower():
        raise HTTPException(403, "Google identity email must match the signed-in workspace account")

    linked_identity = db.query(SupabaseIdentity).filter_by(supabase_user_id=verified["id"]).first()
    if linked_identity and linked_identity.user_id != identity["user"].id:
        raise HTTPException(409, "Google identity is already linked to another workspace account")
    existing_link = db.query(SupabaseIdentity).filter_by(user_id=identity["user"].id).first()
    if existing_link and existing_link.supabase_user_id != verified["id"]:
        raise HTTPException(409, "A different Google identity is already linked to this workspace account")
    if not linked_identity:
        db.add(SupabaseIdentity(supabase_user_id=verified["id"], user_id=identity["user"].id, email=verified["email"], provider="google"))
        db.commit()
    return {"linked": True}

@router.post("/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(func.lower(User.email) == body.email.lower()).first()
    if not user or not user.is_active or not verify_password(body.password, user.password_hash): raise HTTPException(401, "Invalid email or password")
    memberships = db.query(Membership).filter_by(user_id=user.id).all()
    member = next((m for m in memberships if m.organization_id == body.organization_id), None) if body.organization_id else (memberships[0] if len(memberships)==1 else None)
    if not member: raise HTTPException(400, "A valid organisation_id is required for this account")
    return token_pair(db, user, member.organization_id)

@router.post("/refresh")
def refresh(body: RefreshIn, db: Session = Depends(get_db)):
    old = db.query(RefreshSession).filter_by(token_hash=hash_secret(body.refresh_token)).with_for_update().first()
    now = datetime.now(timezone.utc)
    if not old or old.revoked_at: raise HTTPException(401, "Invalid or reused refresh token")
    expiry = old.expires_at if old.expires_at.tzinfo else old.expires_at.replace(tzinfo=timezone.utc)
    if expiry <= now: raise HTTPException(401, "Refresh token expired")
    user = db.get(User, old.user_id)
    if not user or not user.is_active: raise HTTPException(401, "Account inactive")
    old.revoked_at = now; db.commit()
    return token_pair(db, user, old.organization_id)

@router.post("/logout", status_code=204)
def logout(body: RefreshIn, db: Session = Depends(get_db)):
    old = db.query(RefreshSession).filter_by(token_hash=hash_secret(body.refresh_token)).first()
    if old and not old.revoked_at: old.revoked_at = datetime.now(timezone.utc); db.commit()

