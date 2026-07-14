"""
Threat Actor models
"""
from sqlalchemy import Column, String, DateTime, Text, JSON
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid

from app.core.database import Base


class ThreatActor(Base):
    __tablename__ = "threat_actors"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    name = Column(String, unique=True, nullable=False, index=True)
    aliases = Column(JSON, default=list, nullable=False)
    
    description = Column(Text, nullable=True)
    
    sophistication = Column(String, nullable=True)
    motivation = Column(JSON, default=list, nullable=False)
    
    origin_country = Column(String, nullable=True)
    target_countries = Column(JSON, default=list, nullable=False)
    target_industries = Column(JSON, default=list, nullable=False)
    
    mitre_techniques = Column(JSON, default=list, nullable=False)
    tools = Column(JSON, default=list, nullable=False)
    
    associated_campaigns = Column(JSON, default=list, nullable=False)
    
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    
    references = Column(JSON, default=list, nullable=False)
    
    extra_metadata = Column(JSON, default=dict, nullable=False)
    
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    def __repr__(self):
        return f"<ThreatActor(name={self.name})>"
