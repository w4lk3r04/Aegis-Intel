"""
Indicator of Compromise (IOC) models
"""
from sqlalchemy import Column, String, DateTime, Integer, Text, Enum as SQLEnum, JSON, Boolean
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid
import enum

from app.core.database import Base


class IndicatorType(str, enum.Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    FILE_HASH_MD5 = "file_hash_md5"
    FILE_HASH_SHA1 = "file_hash_sha1"
    FILE_HASH_SHA256 = "file_hash_sha256"
    CVE = "cve"
    MUTEX = "mutex"
    REGISTRY_KEY = "registry_key"
    USER_AGENT = "user_agent"


class Indicator(Base):
    __tablename__ = "indicators"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    type = Column(SQLEnum(IndicatorType), nullable=False, index=True)
    value = Column(String, nullable=False, index=True)
    
    description = Column(Text, nullable=True)
    
    confidence = Column(Integer, default=50, nullable=False)
    severity = Column(String, nullable=True, index=True)
    
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    is_active = Column(Boolean, default=True, nullable=False)
    is_false_positive = Column(Boolean, default=False, nullable=False)
    
    sources = Column(JSON, default=list, nullable=False)  # List of source IDs
    
    tags = Column(JSON, default=list, nullable=False)
    
    mitre_techniques = Column(JSON, default=list, nullable=False)
    
    enrichment_data = Column(JSON, default=dict, nullable=False)
    
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    def __repr__(self):
        return f"<Indicator(type={self.type}, value={self.value}, severity={self.severity})>"
