"""CyberSage AI FastAPI Application Entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded

from app.api.routes import router as api_router
from app.core.config import get_settings
from app.core.database import SessionLocal, init_db
from app.core.security import hash_password, limiter
from app.models.entities import Organization, User
from app.services.ws_manager import ws_manager

logger = logging.getLogger(__name__)


def bootstrap_initial_workspace() -> None:
    """Ensure default organization and initial admin/analyst accounts exist on startup."""
    settings = get_settings()
    db = SessionLocal()
    try:
        org = db.query(Organization).filter(Organization.slug == "cybersage-soc").first()
        if not org:
            org = Organization(
                name="CyberSage SOC Operations",
                slug="cybersage-soc",
                hindsight_bank_prefix=settings.HINDSIGHT_BANK_PREFIX,
                read_only_mode=settings.READ_ONLY_INVESTIGATION_MODE,
            )
            db.add(org)
            db.flush()

        admin_email = settings.BOOTSTRAP_ADMIN_EMAIL.strip().lower()
        if not db.query(User).filter(User.email == admin_email).first():
            db.add(
                User(
                    organization_id=org.id,
                    email=admin_email,
                    full_name="SOC Administrator",
                    hashed_password=hash_password(settings.BOOTSTRAP_ADMIN_PASSWORD),
                    role="administrator",
                )
            )
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    bootstrap_initial_workspace()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="CyberSage AI API",
        description="Self-Learning Cybersecurity Incident Intelligence & Response Agent powered by Vectorize Hindsight and Groq.",
        version=settings.APP_VERSION,
        lifespan=lifespan,
    )

    app.state.limiter = limiter

    @app.exception_handler(RateLimitExceeded)
    async def _rate_limit_handler(_request: Request, exc: RateLimitExceeded):
        return JSONResponse(status_code=429, content={"detail": f"Rate limit exceeded: {exc.detail}"})

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    app.include_router(api_router)

    @app.get("/health", tags=["Health"])
    def health():
        return {"status": "ok", "service": settings.APP_NAME, "version": settings.APP_VERSION}

    @app.websocket("/ws/events")
    async def websocket_events(websocket: WebSocket):
        await ws_manager.connect(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)

    return app


app = create_app()
