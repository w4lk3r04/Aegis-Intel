"""
Alert models for threat notifications
"""
from sqlalchemy import Column, String, DateTime, Text, Integer, Enum as SQLEnum, JSON, Boolean
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid
import enum

from app.core.database import Base


class AlertSeverity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(str, enum.Enum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Alert(Base):
    __tablename__ = "alerts"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    
    severity = Column(SQLEnum(AlertSeverity), nullable=False, index=True)
    status = Column(SQLEnum(AlertStatus), default=AlertStatus.NEW, nullable=False, index=True)
    
    relevance_score = Column(Integer, default=0, nullable=False)
    
    source_type = Column(String, nullable=True)
    source_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    
    mitre_techniques = Column(JSON, default=list, nullable=False)
    affected_assets = Column(JSON, default=list, nullable=False)
    
    recommended_actions = Column(JSON, default=list, nullable=False)
    
    notified_via_email = Column(Boolean, default=False, nullable=False)
    notified_via_slack = Column(Boolean, default=False, nullable=False)
    notified_via_webhook = Column(Boolean, default=False, nullable=False)
    
    assigned_to = Column(UUID(as_uuid=True), nullable=True)
    resolved_by = Column(UUID(as_uuid=True), nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    resolution_notes = Column(Text, nullable=True)
    
    alert_metadata = Column(JSON, default=dict, nullable=False)
    
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    def __repr__(self):
        return f"<Alert(id={self.id}, severity={self.severity}, status={self.status})>"
