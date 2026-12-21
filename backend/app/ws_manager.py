"""WebSocket connection manager.

Lives outside the api package so services can broadcast without a circular import.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active:
            self.active.remove(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        payload = json.dumps(message, default=str)
        for connection in list(self.active):
            try:
                await connection.send_text(payload)
            except Exception:  # noqa: BLE001 - drop broken connections
                self.disconnect(connection)


manager = ConnectionManager()
