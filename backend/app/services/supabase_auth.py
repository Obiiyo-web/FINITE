import httpx
from fastapi import HTTPException

from app.core.config import settings


def verify_supabase_google_token(access_token: str) -> dict[str, str]:
    if not settings.supabase_url or not settings.supabase_anon_key:
        raise HTTPException(503, "Supabase authentication is not configured")
    if settings.supabase_anon_key.startswith("sb_secret_"):
        raise HTTPException(503, "Configure a Supabase publishable or legacy anon key, not a secret key")

    try:
        response = httpx.get(
            f"{settings.supabase_url.rstrip('/')}/auth/v1/user",
            headers={"apikey": settings.supabase_anon_key, "Authorization": f"Bearer {access_token}"},
            timeout=5.0,
        )
    except httpx.RequestError:
        raise HTTPException(503, "Unable to verify the Supabase session") from None

    if response.status_code != 200:
        raise HTTPException(401, "Invalid or expired Supabase session")
    try:
        user = response.json()
    except ValueError:
        raise HTTPException(401, "Supabase returned an invalid identity") from None

    app_metadata = user.get("app_metadata") or {}
    providers = app_metadata.get("providers") or []
    if app_metadata.get("provider") != "google" and "google" not in providers:
        raise HTTPException(403, "A Google-authenticated Supabase identity is required")

    user_id = user.get("id")
    email = user.get("email")
    if not user_id or not email or not (user.get("email_confirmed_at") or user.get("confirmed_at")):
        raise HTTPException(401, "Supabase identity must have a confirmed email")

    user_metadata = user.get("user_metadata") or {}
    return {
        "id": str(user_id),
        "email": str(email),
        "full_name": str(user_metadata.get("full_name") or user_metadata.get("name") or str(email).split("@", 1)[0]),
    }