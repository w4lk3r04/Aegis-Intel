"""
Campaign models for threat campaigns
"""
from sqlalchemy import Column, String, DateTime, Text, JSON
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid

from app.core.database import Base


class Campaign(Base):
    __tablename__ = "campaigns"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    name = Column(String, nullable=False, index=True)
    aliases = Column(JSON, default=list, nullable=False)
    
    description = Column(Text, nullable=True)
    
    objectives = Column(JSON, default=list, nullable=False)
    
    threat_actors = Column(JSON, default=list, nullable=False)
    
    target_countries = Column(JSON, default=list, nullable=False)
    target_industries = Column(JSON, default=list, nullable=False)
    
    mitre_techniques = Column(JSON, default=list, nullable=False)
    indicators = Column(JSON, default=list, nullable=False)
    
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    
    references = Column(JSON, default=list, nullable=False)
    
    extra_metadata = Column(JSON, default=dict, nullable=False)
    
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    def __repr__(self):
        return f"<Campaign(name={self.name})>"
