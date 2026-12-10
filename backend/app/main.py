from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import api_router
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.security import hash_password
from app.models.models import User
from app.modules.cve_intel import seed_cve_catalog


def _bootstrap_initial_users() -> None:
    """Seed initial users from environment variables only when DB has zero users."""
    settings = get_settings()
    db = SessionLocal()
    try:
        seed_cve_catalog(db)
        if db.query(User).count() == 0:
            if settings.INITIAL_ADMIN_EMAIL and settings.INITIAL_ADMIN_PASSWORD:
                db.add(
                    User(
                        email=settings.INITIAL_ADMIN_EMAIL.strip().lower(),
                        full_name="GRAY Administrator",
                        role="admin",
                        hashed_password=hash_password(settings.INITIAL_ADMIN_PASSWORD),
                        is_active=True,
                    )
                )
            if settings.INITIAL_ANALYST_EMAIL and settings.INITIAL_ANALYST_PASSWORD:
                db.add(
                    User(
                        email=settings.INITIAL_ANALYST_EMAIL.strip().lower(),
                        full_name="Security Analyst",
                        role="analyst",
                        hashed_password=hash_password(settings.INITIAL_ANALYST_PASSWORD),
                        is_active=True,
                    )
                )
            db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    _bootstrap_initial_users()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="GRAY – Security Assessment Platform API",
        description="Authorized penetration testing, reconnaissance, vulnerability management, and reporting platform.",
        version=settings.APP_VERSION,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health", tags=["Health"])
    def health_check():
        return {
            "status": "healthy",
            "service": settings.APP_NAME,
            "tagline": settings.APP_TAGLINE,
            "version": settings.APP_VERSION,
        }

    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    return app


app = create_app()
