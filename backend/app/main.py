from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.core.database import Base, engine
from app.models import entities  # noqa: F401
from app.api.auth import router as auth_router
from app.api.platform import router as platform_router
from app.api.billing import router as billing_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield

app=FastAPI(title=settings.app_name,version="0.3.0",lifespan=lifespan)
app.add_middleware(CORSMiddleware,allow_origins=[settings.frontend_origin],allow_credentials=True,
                   allow_methods=["GET","POST","PATCH","OPTIONS"],allow_headers=["Authorization","Content-Type","X-Agent-Key","X-Request-ID"])
app.include_router(auth_router,prefix=settings.api_prefix)
app.include_router(platform_router,prefix=settings.api_prefix)
app.include_router(billing_router,prefix=settings.api_prefix)
@app.get("/health",tags=["operations"])
def health(): return {"status":"ok","version":"0.3.0","mode":settings.environment}
