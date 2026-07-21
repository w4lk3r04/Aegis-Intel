from sqlalchemy import Column, String, DateTime, Text, Boolean, JSON
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid

from app.core.database import Base


class Defacement(Base):
    __tablename__ = "defacements"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    url = Column(String, nullable=False, index=True)
    target = Column(String, nullable=True)

    attacker_handle = Column(String, nullable=True, index=True)
    country_code = Column(String(2), nullable=True, index=True)

    timestamp = Column(DateTime, nullable=True, index=True)

    is_seizure = Column(Boolean, default=False, nullable=False)
    operation_name = Column(String, nullable=True)

    target_industry = Column(String, nullable=True)
    mirror_url = Column(String, nullable=True)

    attributed_actor_id = Column(UUID(as_uuid=True), nullable=True)
    attributed_actor_name = Column(String, nullable=True)

    source = Column(String, nullable=True)
    raw_data = Column(JSON, default=dict, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<Defacement(url={self.url}, handle={self.attacker_handle}, country={self.country_code})>"
