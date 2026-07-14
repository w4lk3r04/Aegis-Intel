"""
Report models for threat intelligence reports
"""
from sqlalchemy import Column, String, DateTime, Text, JSON, Enum as SQLEnum
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid
import enum

from app.core.database import Base


class ReportType(str, enum.Enum):
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    INCIDENT = "incident"
    CUSTOM = "custom"


class Report(Base):
    __tablename__ = "reports"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    title = Column(String, nullable=False)
    report_type = Column(SQLEnum(ReportType), nullable=False, index=True)
    
    executive_summary = Column(Text, nullable=True)
    content = Column(Text, nullable=False)
    
    start_date = Column(DateTime, nullable=True)
    end_date = Column(DateTime, nullable=True)
    
    key_findings = Column(JSON, default=list, nullable=False)
    recommendations = Column(JSON, default=list, nullable=False)
    
    statistics = Column(JSON, default=dict, nullable=False)
    
    created_by = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    extra_metadata = Column(JSON, default=dict, nullable=False)
    
    def __repr__(self):
        return f"<Report(title={self.title}, type={self.report_type})>"
