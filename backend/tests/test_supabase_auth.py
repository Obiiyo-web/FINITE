import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api import auth
from app.core.config import settings
from app.core.database import Base, engine
from app.main import app
from app.models.entities import SupabaseIdentity
from app.services.supabase_auth import verify_supabase_google_token

client = TestClient(app)


def reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_supabase_token_is_verified_by_project_auth_api(monkeypatch):
    monkeypatch.setattr(settings, "supabase_url", "https://project.supabase.co")
    monkeypatch.setattr(settings, "supabase_anon_key", "sb_publishable_public-key")

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {
                "id": "supabase-user-id",
                "email": "person@example.com",
                "email_confirmed_at": "2026-01-01T00:00:00Z",
                "app_metadata": {"provider": "google", "providers": ["google"]},
                "user_metadata": {"full_name": "Test Person"},
            }

    def fake_get(url, headers, timeout):
        assert url == "https://project.supabase.co/auth/v1/user"
        assert headers == {"apikey": "sb_publishable_public-key", "Authorization": "Bearer provider-token"}
        assert timeout == 5.0
        return Response()

    monkeypatch.setattr("app.services.supabase_auth.httpx.get", fake_get)
    assert verify_supabase_google_token("provider-token") == {
        "id": "supabase-user-id",
        "email": "person@example.com",
        "full_name": "Test Person",
    }


def test_supabase_secret_key_is_not_accepted_as_anon_key(monkeypatch):
    monkeypatch.setattr(settings, "supabase_url", "https://project.supabase.co")
    monkeypatch.setattr(settings, "supabase_anon_key", "sb_secret_do-not-use-in-client-or-auth")
    with pytest.raises(HTTPException) as error:
        verify_supabase_google_token("provider-token")
    assert error.value.status_code == 503


def test_existing_email_requires_authenticated_explicit_link(monkeypatch):
    reset_db()
    verified = {"id": "supabase-user-id", "email": "admin@example.com", "full_name": "Admin User"}
    monkeypatch.setattr(auth, "verify_supabase_google_token", lambda token: verified)

    registered = client.post("/api/v1/auth/register", json={
        "organization_name": "Test Workspace",
        "full_name": "Admin User",
        "email": "admin@example.com",
        "password": "Long-password-for-test-123!",
    })
    assert registered.status_code == 201, registered.text
    body = {"access_token": "provider-token"}

    refused = client.post("/api/v1/auth/supabase/google", json=body)
    assert refused.status_code == 409, refused.text

    linked = client.post(
        "/api/v1/auth/supabase/google/link",
        json=body,
        headers={"Authorization": f"Bearer {registered.json()['access_token']}"},
    )
    assert linked.status_code == 200 and linked.json() == {"linked": True}

    signed_in = client.post("/api/v1/auth/supabase/google", json=body)
    assert signed_in.status_code == 200, signed_in.text