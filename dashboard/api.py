from fastapi import APIRouter, WebSocket, Request, HTTPException
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse
from dashboard.websocket import manager
from database.db import SessionLocal
from database.models import Alert
from alerts.session_manager import session_manager
import json

router = APIRouter()

templates = Jinja2Templates(directory="dashboard/templates")

@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {"request": request}
    )

@router.websocket("/ws/alerts")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except Exception as e:
        print(f"WebSocket error: {e}")
    finally:
        manager.disconnect(websocket)

@router.websocket("/ws/chat")
async def chat_websocket_endpoint(websocket: WebSocket):
    await manager.connect_chat(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            message = json.loads(data)
            await manager.broadcast_chat(message)
    except Exception as e:
        print(f"Chat WebSocket error: {e}")
    finally:
        manager.disconnect(websocket)

@router.get("/api/sessions")
async def get_sessions():
    """Get all sessions"""
    sessions = session_manager.get_sessions()
    print(f"API /api/sessions called, returning {len(sessions)} sessions")
    return sessions

@router.get("/api/session/{session_id}")
async def get_session(session_id: str):
    """Get specific session"""
    print(f"API /api/session/{session_id} called")
    session = session_manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return session

@router.get("/alerts")
async def get_alerts():
    db = SessionLocal()
    alerts = db.query(Alert).all()
    return alerts
