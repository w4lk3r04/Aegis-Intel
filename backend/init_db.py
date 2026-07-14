#!/usr/bin/env python3
"""
Initialize database tables
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from app.core.database import engine, Base
from app.models import (
    user, alert, vulnerability, indicator, feed,
    campaign, threat_actor, report, audit_log
)

async def init_db():
    """Create all database tables"""
    print("Creating database tables...")
    print(f"Registered tables: {', '.join(Base.metadata.tables.keys())}")
    
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    
    print("✓ Database tables created successfully!")

if __name__ == "__main__":
    asyncio.run(init_db())
