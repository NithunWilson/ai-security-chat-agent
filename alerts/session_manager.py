# alerts/session_manager.py
import uuid
import json
import hashlib
from datetime import datetime, timedelta
from database.db import SessionLocal
from database.models import Session as DBSession
from sqlalchemy import desc

class SessionManager:
    def __init__(self):
        self.db = SessionLocal()
    
    def _generate_request_hash(self, request):
        """Generate a unique hash for a request to group related detections"""
        if isinstance(request, dict):
            url = request.get("url", "")
            params = str(request.get("params", ""))
            ip = request.get("ip", "")
        else:
            url = str(request.url) if hasattr(request, 'url') else ""
            params = str(dict(request.query_params)) if hasattr(request, 'query_params') else ""
            ip = request.client.host if hasattr(request, 'client') else ""
        
        # Create a unique string for this request (without timestamp)
        unique_str = f"{url}:{params}:{ip}"
        return hashlib.md5(unique_str.encode()).hexdigest()
    
    def create_session(self, alerts, request):
        """
        Create a new session or update existing one for multiple alerts
        alerts: list of alert dictionaries from different detectors
        """
        request_hash = self._generate_request_hash(request)
        
        # Check if we already have a session for this request in the last 5 minutes
        existing_session = self.db.query(DBSession)\
            .filter(DBSession.request_hash == request_hash)\
            .filter(DBSession.timestamp > datetime.now() - timedelta(minutes=5))\
            .first()
        
        if existing_session:
            # Update existing session with the highest confidence alert
            print(f"📝 Updating existing session: {existing_session.session_id}")
            
            # Find the alert with highest confidence
            if alerts:
                best_alert = max(alerts, key=lambda x: x['confidence'])
                
                # Update if this alert has higher confidence
                if best_alert['confidence'] > existing_session.confidence:
                    existing_session.vulnerability = best_alert['vulnerability']
                    existing_session.confidence = best_alert['confidence']
                    
                # Update the alerts list
                if existing_session.all_alerts is None:
                    existing_session.all_alerts = []
                
                # Add new alerts that aren't already there
                for alert in alerts:
                    alert_exists = any(
                        a.get('vulnerability') == alert['vulnerability'] 
                        for a in existing_session.all_alerts
                    )
                    if not alert_exists:
                        existing_session.all_alerts.append({
                            'vulnerability': alert['vulnerability'],
                            'confidence': alert['confidence'],
                            'detector': alert.get('detector', 'unknown')
                        })
                
                self.db.commit()
                return existing_session.to_dict()
        
        # No existing session, create a new one
        session_id = str(uuid.uuid4())
        
        # Handle different request formats
        if isinstance(request, dict):
            url = request.get("url", "N/A")
            params = request.get("params", "")
            ip = request.get("ip", "N/A")
            method = request.get("method", "GET")
        else:
            url = str(request.url) if hasattr(request, 'url') else "N/A"
            params = dict(request.query_params) if hasattr(request, 'query_params') else ""
            ip = request.client.host if hasattr(request, 'client') else "N/A"
            method = request.method if hasattr(request, 'method') else "GET"

        # Convert params to string if it's a dict
        if isinstance(params, dict):
            params_str = json.dumps(params)
        else:
            params_str = str(params)

        # Find the alert with highest confidence to be the primary
        if alerts:
            best_alert = max(alerts, key=lambda x: x['confidence'])
            primary_vulnerability = best_alert['vulnerability']
            primary_confidence = best_alert['confidence']
            
            # Store all alerts
            all_alerts = [
                {
                    'vulnerability': alert['vulnerability'],
                    'confidence': alert['confidence'],
                    'detector': alert.get('detector', 'unknown')
                }
                for alert in alerts
            ]
        else:
            primary_vulnerability = "Unknown"
            primary_confidence = 0.0
            all_alerts = []

        # Create database session
        db_session = DBSession(
            session_id=session_id,
            request_hash=request_hash,
            vulnerability=primary_vulnerability,
            confidence=primary_confidence,
            all_alerts=all_alerts,  # Store all detected alerts
            url=url,
            payload=params_str,
            ip=ip,
            method=method,
            messages=[]
        )
        
        self.db.add(db_session)
        self.db.commit()
        
        print(f"✅ New session created: {session_id}")
        print(f"   Primary: {primary_vulnerability} ({primary_confidence:.2f})")
        print(f"   All alerts: {len(all_alerts)}")
        
        return db_session.to_dict()

    def get_sessions(self, limit=100):
        """Get all sessions from database"""
        sessions = self.db.query(DBSession)\
            .order_by(desc(DBSession.timestamp))\
            .limit(limit)\
            .all()
        
        return {s.session_id: s.to_dict() for s in sessions}

    def get_session(self, session_id):
        """Get a specific session"""
        session = self.db.query(DBSession)\
            .filter(DBSession.session_id == session_id)\
            .first()
        
        if session:
            return session.to_dict()
        return None

    def add_message(self, session_id, role, content):
        """Add a message to a session"""
        session = self.db.query(DBSession)\
            .filter(DBSession.session_id == session_id)\
            .first()
        
        if session:
            if session.messages is None:
                session.messages = []
                
            current_time = datetime.now().strftime("%d/%m/%Y, %I:%M:%S %p")
            
            session.messages.append({
                "role": role,
                "content": content,
                "time": current_time
            })
            
            self.db.commit()
            return True
        return False

    def delete_session(self, session_id):
        """Delete a session from database"""
        session = self.db.query(DBSession)\
            .filter(DBSession.session_id == session_id)\
            .first()
        
        if session:
            self.db.delete(session)
            self.db.commit()
            print(f"🗑️ Session deleted: {session_id}")
            return True
        return False

    def clear_old_sessions(self, days=7):
        """Clear sessions older than specified days"""
        cutoff = datetime.now() - timedelta(days=days)
        
        old_sessions = self.db.query(DBSession)\
            .filter(DBSession.timestamp < cutoff)\
            .delete()
        
        self.db.commit()
        print(f"🧹 Cleared {old_sessions} old sessions")
        return old_sessions
    
    def search_sessions(self, query):
        """Search sessions by vulnerability type or payload"""
        sessions = self.db.query(DBSession)\
            .filter(
                (DBSession.vulnerability.contains(query)) |
                (DBSession.payload.contains(query)) |
                (DBSession.url.contains(query))
            )\
            .order_by(desc(DBSession.timestamp))\
            .all()
        
        return {s.session_id: s.to_dict() for s in sessions}


# Create global instance - THIS MUST BE AT THE BOTTOM
session_manager = SessionManager()
