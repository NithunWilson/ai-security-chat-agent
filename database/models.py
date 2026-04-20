# database/models.py
from sqlalchemy import Column, Integer, String, Float, Text, DateTime, JSON
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime

Base = declarative_base()

class Alert(Base):
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True)
    session_id = Column(String, index=True)
    vulnerability = Column(String)
    confidence = Column(Float)
    request_data = Column(Text)
    mitigation = Column(Text)
    timestamp = Column(DateTime, default=datetime.now)

class Session(Base):
    __tablename__ = "sessions"
    
    id = Column(Integer, primary_key=True)
    session_id = Column(String, unique=True, index=True)
    request_hash = Column(String, index=True)
    vulnerability = Column(String)
    confidence = Column(Float)
    all_alerts = Column(JSON, default=list)
    url = Column(Text)
    payload = Column(Text)
    ip = Column(String)
    method = Column(String)
    timestamp = Column(DateTime, default=datetime.now)
    messages = Column(JSON, default=list)
    
    def to_dict(self):
        """Convert session to dictionary for API responses"""
        # Use ISO 8601 format — JavaScript's new Date() parses this reliably
        time_str = self.timestamp.isoformat() if self.timestamp else None

        return {
            "id": self.session_id,
            "vulnerability": self.vulnerability,
            "confidence": self.confidence,
            "all_alerts": self.all_alerts or [],
            "url": self.url,
            "payload": self.payload,
            "ip": self.ip,
            "method": self.method,
            "time": time_str,
            "messages": self.messages or []
        }
