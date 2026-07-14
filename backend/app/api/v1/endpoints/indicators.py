"""
Indicators of Compromise (IOC) API endpoints — real database queries.
"""
from fastapi import APIRouter, Depends, Query, HTTPException, Body
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from typing import Optional
import uuid
import logging

from app.core.database import get_db
from app.models.indicator import Indicator, IndicatorType

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/stats/summary")
async def get_indicator_stats(db: AsyncSession = Depends(get_db)):
    """Indicator counts: total and breakdown by type."""
    try:
        total = (await db.execute(select(func.count(Indicator.id)))).scalar_one()
        type_result = await db.execute(
            select(Indicator.type, func.count(Indicator.id)).group_by(Indicator.type)
        )
        by_type = {row[0].value: row[1] for row in type_result.all()}
        return {"total": total, "by_type": by_type}
    except Exception as exc:
        logger.error("Failed to get indicator stats: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve indicator stats")


@router.get("/")
async def list_indicators(
    type:     Optional[IndicatorType] = None,
    severity: Optional[str]          = None,
    limit:    int = Query(50, ge=1, le=100),
    offset:   int = Query(0, ge=0),
    db:       AsyncSession = Depends(get_db),
):
    """List indicators with optional type/severity filters and pagination."""
    try:
        query       = select(Indicator).order_by(desc(Indicator.last_seen))
        count_query = select(func.count(Indicator.id))

        if type:
            query       = query.where(Indicator.type == type)
            count_query = count_query.where(Indicator.type == type)
        if severity:
            query       = query.where(Indicator.severity == severity)
            count_query = count_query.where(Indicator.severity == severity)

        total      = (await db.execute(count_query)).scalar_one()
        result     = await db.execute(query.offset(offset).limit(limit))
        indicators = result.scalars().all()

        return {
            "indicators": [_serialize_indicator(i) for i in indicators],
            "total": total, "limit": limit, "offset": offset,
        }
    except Exception as exc:
        logger.error("Failed to list indicators: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve indicators")


@router.post("/search")
async def search_indicators(
    query: str = Body(..., embed=True),
    limit: int = Query(20, ge=1, le=100),
    db:    AsyncSession = Depends(get_db),
):
    """Full-text search on indicator value (case-insensitive)."""
    if not query or not query.strip():
        raise HTTPException(status_code=400, detail="Search query must not be empty")
    try:
        result = await db.execute(
            select(Indicator)
            .where(Indicator.value.ilike(f"%{query.strip()}%"))
            .order_by(desc(Indicator.last_seen))
            .limit(limit)
        )
        indicators = result.scalars().all()
        return {"query": query, "results": [_serialize_indicator(i) for i in indicators], "count": len(indicators)}
    except Exception as exc:
        logger.error("Indicator search failed for %r: %s", query, exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Search failed")


@router.get("/{indicator_id}")
async def get_indicator(indicator_id: str, db: AsyncSession = Depends(get_db)):
    """Retrieve a single indicator by UUID."""
    try:
        ind_uuid = uuid.UUID(indicator_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid indicator ID format")
    try:
        result    = await db.execute(select(Indicator).where(Indicator.id == ind_uuid))
        indicator = result.scalar_one_or_none()
    except Exception as exc:
        logger.error("DB error fetching indicator %s: %s", indicator_id, exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve indicator")
    if not indicator:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return _serialize_indicator(indicator)


def _serialize_indicator(i: Indicator) -> dict:
    return {
        "id":                str(i.id),
        "type":              i.type.value,
        "value":             i.value,
        "description":       i.description,
        "confidence":        i.confidence,
        "severity":          i.severity,
        "is_active":         i.is_active,
        "is_false_positive": i.is_false_positive,
        "sources":           i.sources          or [],
        "tags":              i.tags             or [],
        "mitre_techniques":  i.mitre_techniques or [],
        "first_seen":        i.first_seen.isoformat(),
        "last_seen":         i.last_seen.isoformat(),
    }
