"""
Feed models for threat intelligence sources
"""
from sqlalchemy import Column, String, Boolean, DateTime, Integer, Text, Enum as SQLEnum, JSON
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid
import enum

from app.core.database import Base


class FeedType(str, enum.Enum):
    OSINT = "osint"
    VULNERABILITY = "vulnerability"
    DARK_WEB = "dark_web"
    REGULATORY = "regulatory"
    BREACH = "breach"


class FeedProtocol(str, enum.Enum):
    REST = "rest"
    RSS = "rss"
    TAXII = "taxii"
    STIX = "stix"


class FeedSource(Base):
    __tablename__ = "feed_sources"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String, unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    
    feed_type = Column(SQLEnum(FeedType), nullable=False)
    protocol = Column(SQLEnum(FeedProtocol), nullable=False)
    
    url = Column(String, nullable=False)
    api_key = Column(String, nullable=True)
    
    is_active = Column(Boolean, default=True, nullable=False)
    collection_interval = Column(Integer, default=21600, nullable=False)  # 6 hours in seconds
    
    last_collection = Column(DateTime, nullable=True)
    last_success = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    
    total_items_collected = Column(Integer, default=0, nullable=False)
    
    config = Column(JSON, default=dict, nullable=False)
    
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    def __repr__(self):
        return f"<FeedSource(name={self.name}, type={self.feed_type}, active={self.is_active})>"


class Feed(Base):
    __tablename__ = "feeds"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    
    external_id = Column(String, nullable=True, index=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    
    stix_object = Column(JSON, nullable=False)  # STIX 2.1 normalized object
    
    relevance_score = Column(Integer, default=0, nullable=False)
    confidence = Column(Integer, default=50, nullable=False)
    
    pir_classification = Column(String, nullable=True, index=True)
    sir_classification = Column(String, nullable=True, index=True)
    
    severity = Column(String, nullable=True, index=True)
    
    enriched = Column(Boolean, default=False, nullable=False)
    enrichment_data = Column(JSON, default=dict, nullable=False)
    
    published_date = Column(DateTime, nullable=True)
    collected_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    def __repr__(self):
        return f"<Feed(id={self.id}, title={self.title[:50]}, relevance={self.relevance_score})>"
