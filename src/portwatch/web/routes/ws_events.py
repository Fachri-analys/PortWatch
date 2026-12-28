"""WebSocket routes for real-time live events and alerts broadcasting."""
from __future__ import annotations

import asyncio
from typing import Any, Optional

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ...logging_setup import get_logger

log = get_logger()

router = APIRouter(tags=["WebSocket Realtime"])


class ConnectionManager:
    """Manages active WebSocket connections for live telemetry broadcasting."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    async def connect(self, websocket: WebSocket) -> None:
        self._loop = asyncio.get_running_loop()
        await websocket.accept()
        self.active_connections.append(websocket)
        log.info("WebSocket connected. Total active clients: %d", len(self.active_connections))

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            log.info("WebSocket disconnected. Remaining clients: %d", len(self.active_connections))

    async def broadcast(self, message: dict[str, Any]) -> None:
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception as exc:
                log.warning("Failed to push websocket message: %s", exc)
                self.disconnect(connection)

    def broadcast_sync(self, message: dict[str, Any]) -> None:
        """Thread-safe helper to push a WebSocket message from synchronous code."""
        if not self.active_connections or self._loop is None or self._loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(self.broadcast(message), self._loop)
        except Exception as exc:
            log.debug("broadcast_sync skipped: %s", exc)


manager = ConnectionManager()


@router.websocket("/ws/events")
async def websocket_events_endpoint(websocket: WebSocket) -> None:
    """WebSocket endpoint pushing real-time USB recon alerts and detection scenario events."""
    await manager.connect(websocket)
    try:
        # Send initial welcome and state message
        await websocket.send_json({
            "type": "connection_established",
            "message": "Connected to PortWatch Real-Time Event Stream.",
        })
        while True:
            # Keep connection alive, listen for client heartbeat or pings
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as exc:
        log.warning("WebSocket exception: %s", exc)
        manager.disconnect(websocket)
