"""
Indicators API endpoints
"""
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc, or_
from typing import Optional
import uuid

from app.core.database import get_db
from app.models.indicator import Indicator, IndicatorType

router = APIRouter()


@router.get("/")
async def list_indicators(
    type: Optional[IndicatorType] = None,
    severity: Optional[str] = None,
    limit: int = Query(50, le=100),
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
):
    """List indicators of compromise"""
    query = select(Indicator).order_by(desc(Indicator.last_seen))
    count_query = select(func.count(Indicator.id))

    if type:
        query = query.where(Indicator.type == type)
        count_query = count_query.where(Indicator.type == type)
    if severity:
        query = query.where(Indicator.severity == severity)
        count_query = count_query.where(Indicator.severity == severity)

    total = (await db.execute(count_query)).scalar_one()
    result = await db.execute(query.offset(offset).limit(limit))
    indicators = result.scalars().all()

    return {
        "indicators": [_serialize_indicator(i) for i in indicators],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/stats/summary")
async def get_indicator_stats(db: AsyncSession = Depends(get_db)):
    """Get indicator statistics"""
    total = (await db.execute(select(func.count(Indicator.id)))).scalar_one()

    type_result = await db.execute(
        select(Indicator.type, func.count(Indicator.id)).group_by(Indicator.type)
    )
    by_type = {row[0].value: row[1] for row in type_result.all()}

    return {"total": total, "by_type": by_type}


@router.post("/search")
async def search_indicators(query: str, db: AsyncSession = Depends(get_db)):
    """Search indicators by value"""
    result = await db.execute(
        select(Indicator)
        .where(Indicator.value.ilike(f"%{query}%"))
        .limit(20)
    )
    indicators = result.scalars().all()
    return {"results": [_serialize_indicator(i) for i in indicators]}


@router.get("/{indicator_id}")
async def get_indicator(indicator_id: str, db: AsyncSession = Depends(get_db)):
    """Get indicator by ID"""
    result = await db.execute(
        select(Indicator).where(Indicator.id == uuid.UUID(indicator_id))
    )
    indicator = result.scalar_one_or_none()
    if not indicator:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return _serialize_indicator(indicator)


def _serialize_indicator(i: Indicator) -> dict:
    return {
        "id": str(i.id),
        "type": i.type.value,
        "value": i.value,
        "description": i.description,
        "confidence": i.confidence,
        "severity": i.severity,
        "is_active": i.is_active,
        "is_false_positive": i.is_false_positive,
        "sources": i.sources,
        "tags": i.tags,
        "mitre_techniques": i.mitre_techniques,
        "first_seen": i.first_seen.isoformat(),
        "last_seen": i.last_seen.isoformat(),
    }
