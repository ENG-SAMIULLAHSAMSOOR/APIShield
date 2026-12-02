"""APIShield — FastAPI application entry point.

Run:  uvicorn backend.main:app --reload
Docs: http://127.0.0.1:8000/docs
"""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from backend.database import SessionLocal, mark_interrupted_scans, upgrade_database
from backend.routes.scans import router as scans_router
from backend.routes.auth import router as auth_router
from backend.security import get_jwt_secret
from backend.cloud_security import validate_cloud_configuration
from backend.deployment import is_interactive
from backend.routes.lab_scans import router as lab_scans_router

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("apishield")


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_cloud_configuration()
    get_jwt_secret()
    upgrade_database()
    with SessionLocal.begin() as db:
        mark_interrupted_scans(db)
    from backend.cloud_demo import initialize_demo
    if not is_interactive():
        initialize_demo()
    yield


app = FastAPI(title="APIShield", version="1.0.1",
              description="API security scanner and risk assessment platform. Authorized targets only.",
              lifespan=lifespan)
app.mount("/static", StaticFiles(directory=FRONTEND / "static"), name="static")
templates = Jinja2Templates(directory=FRONTEND / "templates")
app.include_router(scans_router)
app.include_router(auth_router, prefix="/api/auth")
app.include_router(auth_router, prefix="/api/v1/auth")


@app.get("/api/health", tags=["system"])
def health():
    return {"status": "ok", "service": "apishield", "version": app.version}


@app.get("/", include_in_schema=False)
def index(request: Request):
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {"interactive_mode": is_interactive()}
    )


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unhandled error on %s", request.url.path)       # details stay in the server log
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
    return resp


import os as cloud_os

@app.middleware("http")
async def protect_public_demo(request, call_next):
    if is_interactive() and request.method == "POST":
        if request.url.path == "/api/lab-scans":
            return await call_next(request)

    if cloud_os.getenv("APISHIELD_CLOUD_MODE", "0") != "0":
        allowed_auth = {
            "/api/auth/login",
            "/api/auth/refresh",
            "/api/auth/logout",
            "/api/v1/auth/login",
            "/api/v1/auth/refresh",
            "/api/v1/auth/logout",
        }

        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            if not (
                request.method == "POST"
                and request.url.path in allowed_auth
            ):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Public demonstration is read-only."}
                )

    return await call_next(request)


app.include_router(lab_scans_router)
