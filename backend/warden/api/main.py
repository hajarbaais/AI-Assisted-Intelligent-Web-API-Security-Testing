"""FastAPI application.  Run:  uvicorn warden.api.main:app --reload"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from warden import __version__
from warden.config import settings
from warden.core.plugin import all_plugins
from warden.db import init_db
from warden.api.routes import appmodel, engagements, ws

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="WARDEN API", version=__version__, lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"],
                   allow_headers=["*"])
app.include_router(engagements.router)
app.include_router(ws.router)
app.include_router(appmodel.router)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "eager_tasks": settings.eager_tasks,
            "llm_model": settings.llm_model, "proxy_firewall": bool(settings.proxy_url)}


@app.get("/api/plugins")
def plugins():
    return [{"id": c.meta.id, "name": c.meta.name, "category": c.meta.category,
             "intensity": c.meta.intensity, "wstg": list(c.meta.wstg), "description": c.meta.description}
            for c in all_plugins().values()]
