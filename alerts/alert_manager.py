# alerts/alert_manager.py
from dashboard.websocket import manager
from database.db import SessionLocal
from database.models import Alert
from alerts.session_manager import session_manager
import asyncio

class AlertManager:
    async def create_alert(self, alert, request, mitigation):
        db = SessionLocal()
        
        # First create the session (this will save to database)
        session = session_manager.create_session(alert, request)
        
        # Then create the alert record
        record = Alert(
            session_id=session["id"],
            vulnerability=alert["vulnerability"],
            confidence=alert["confidence"],
            request_data=str(request),
            mitigation=mitigation
        )
        
        db.add(record)
        db.commit()
        
        # Broadcast to WebSocket
        await manager.broadcast({
            "vulnerability": alert["vulnerability"],
            "confidence": alert["confidence"],
            "mitigation": mitigation,
            "session_id": session["id"]
        })
        
        print(f"📢 Alert broadcast for session {session['id']}")

# Global instance
alert_manager = AlertManager()
