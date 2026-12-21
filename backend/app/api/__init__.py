"""API routers."""

from fastapi import APIRouter

from . import decoys, events, health, incidents, ws

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(incidents.router)
api_router.include_router(events.router)
api_router.include_router(decoys.router)

ws_router = ws.router
