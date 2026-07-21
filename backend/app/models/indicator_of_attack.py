from sqlalchemy import Column, String, DateTime, Text, Integer, JSON, Boolean, Enum as SQLEnum
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid
import enum

from app.core.database import Base


class IoAPatternType(str, enum.Enum):
    SIGMA = "sigma"
    YARA = "yara"
    SNORT = "snort"
    BEHAVIORAL = "behavioral"
    KILL_CHAIN = "kill_chain"


class IndicatorOfAttack(Base):
    __tablename__ = "indicators_of_attack"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    pattern_type = Column(SQLEnum(IoAPatternType), nullable=False, index=True)
    pattern_content = Column(Text, nullable=True)
    pattern_name = Column(String, nullable=True)

    description = Column(Text, nullable=True)
    mitre_technique_id = Column(String, nullable=True, index=True)
    mitre_technique_name = Column(String, nullable=True)
    mitre_tactic = Column(String, nullable=True)
    kill_chain_phase = Column(String, nullable=True)

    confidence = Column(Integer, default=50, nullable=False)
    severity = Column(String, nullable=True, index=True)

    actor_attribution = Column(JSON, default=list, nullable=False)
    related_iocs = Column(JSON, default=list, nullable=False)

    source = Column(String, nullable=True)
    source_reference = Column(String, nullable=True)

    is_active = Column(Boolean, default=True, nullable=False)

    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<IndicatorOfAttack(pattern={self.pattern_name}, technique={self.mitre_technique_id})>"
