"""BLACKSITE API entrypoint. Run: uvicorn app.main:app"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .db import SessionLocal, init_db
from . import modules, scans  # noqa: F401  (importing modules registers the scan kinds)
from .routers import analysis, auth, ops, system, workspaces


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    scans.reap_interrupted(SessionLocal)
    yield


app = FastAPI(title="BLACKSITE", version="0.3.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
                   allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"   # never cache authenticated API data
    return response


for r in (auth.router, workspaces.router, system.router, ops.router, analysis.router, analysis.sample_router):
    app.include_router(r)
