from sqlalchemy import Column, String, DateTime, Text, Integer, JSON, Boolean
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
import uuid

from app.core.database import Base


class ScamNetwork(Base):
    __tablename__ = "scam_networks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    label = Column(String, nullable=False)

    domain_count = Column(Integer, default=0, nullable=False)
    domains = Column(JSON, default=list, nullable=False)

    hosting_provider = Column(String, nullable=True)
    registrar = Column(String, nullable=True)
    ssl_issuer = Column(String, nullable=True)

    common_ports = Column(JSON, default=list, nullable=False)
    countries = Column(JSON, default=list, nullable=False)

    severity = Column(String, nullable=True, index=True)

    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)

    attributed_actor_id = Column(UUID(as_uuid=True), nullable=True)
    attributed_actor_name = Column(String, nullable=True)

    cluster_data = Column(JSON, default=dict, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<ScamNetwork(label={self.label}, domains={self.domain_count})>"
