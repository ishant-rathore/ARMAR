"""WebSocket channel that pushes incident updates to dashboard clients."""

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..ws_manager import manager

router = APIRouter()


@router.websocket("/ws/incidents")
async def incidents_feed(websocket: WebSocket) -> None:
    """Push-only feed. Client messages are ignored."""
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
