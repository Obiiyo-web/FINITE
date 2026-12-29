from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import model_validator

class Settings(BaseSettings):
    app_name: str = "FINITE"
    environment: str = "development"
    api_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./uaal_dev.db"
    jwt_secret: str = "INSECURE_DEVELOPMENT_SECRET_CHANGE_THIS"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 10
    refresh_token_days: int = 7
    frontend_origin: str = "http://localhost:5173"

    supabase_url: str = ""
    supabase_anon_key: str = ""
    integration_encryption_key: str = ""

    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    stripe_free_price_id: str = ""
    stripe_starter_price_id: str = ""
    stripe_pro_price_id: str = ""
    stripe_enterprise_price_id: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def require_production_secret(self):
        if self.environment.lower() != "development":
            if len(self.jwt_secret) < 32 or self.jwt_secret == "INSECURE_DEVELOPMENT_SECRET_CHANGE_THIS":
                raise ValueError("Set a unique JWT_SECRET of at least 32 characters outside development")
        return self

settings = Settings()
