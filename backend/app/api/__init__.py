"""API routers."""

from fastapi import APIRouter

from . import (
    actions,
    ai_config,
    assistant,
    audit,
    auth,
    decoys,
    detection_lab,
    events,
    health,
    incidents,
    learning,
    metrics,
    websites,
    ws,
)

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(websites.router)
api_router.include_router(ai_config.router)
api_router.include_router(detection_lab.router)
api_router.include_router(learning.router)
api_router.include_router(incidents.router)
api_router.include_router(events.router)
api_router.include_router(decoys.router)
api_router.include_router(actions.router)
api_router.include_router(audit.router)
api_router.include_router(assistant.router)
api_router.include_router(metrics.router)

ws_router = ws.router
