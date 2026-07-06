"""
Dashboard API endpoints
"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from datetime import datetime, timedelta
import json

from app.core.database import get_db
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.models.vulnerability import Vulnerability
from app.models.indicator import Indicator
from app.core.config import settings

router = APIRouter()


@router.get("/overview")
async def get_dashboard_overview(db: AsyncSession = Depends(get_db)):
    """Get dashboard overview statistics"""

    # Total & critical alerts
    total_alerts = (await db.execute(select(func.count(Alert.id)))).scalar_one()
    critical_alerts = (await db.execute(
        select(func.count(Alert.id)).where(Alert.severity == AlertSeverity.CRITICAL)
    )).scalar_one()
    high_alerts = (await db.execute(
        select(func.count(Alert.id)).where(Alert.severity == AlertSeverity.HIGH)
    )).scalar_one()

    # Vulnerabilities
    total_vulns = (await db.execute(select(func.count(Vulnerability.id)))).scalar_one()
    kev_count = (await db.execute(
        select(func.count(Vulnerability.id)).where(Vulnerability.is_kev == True)
    )).scalar_one()

    # Indicators
    total_indicators = (await db.execute(select(func.count(Indicator.id)))).scalar_one()

    # Recent critical alerts (last 5)
    recent_result = await db.execute(
        select(Alert)
        .where(Alert.severity.in_([AlertSeverity.CRITICAL, AlertSeverity.HIGH]))
        .order_by(desc(Alert.created_at))
        .limit(5)
    )
    recent_alerts = recent_result.scalars().all()

    return {
        "total_alerts": total_alerts,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "total_vulnerabilities": total_vulns,
        "kev_count": kev_count,
        "total_indicators": total_indicators,
        "active_campaigns": 0,
        "recent_threats": [
            {
                "id": str(a.id),
                "title": a.title,
                "severity": a.severity.value,
                "status": a.status.value,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_alerts
        ],
    }


@router.get("/threat-timeline")
async def get_threat_timeline(days: int = 30, db: AsyncSession = Depends(get_db)):
    """Get threat activity timeline grouped by day"""
    since = datetime.utcnow() - timedelta(days=days)

    result = await db.execute(
        select(
            func.date_trunc("day", Alert.created_at).label("day"),
            func.count(Alert.id).label("count"),
        )
        .where(Alert.created_at >= since)
        .group_by("day")
        .order_by("day")
    )
    rows = result.all()

    return {
        "timeline": [
            {"date": row.day.strftime("%Y-%m-%d"), "count": row.count}
            for row in rows
        ]
    }


@router.get("/severity-distribution")
async def get_severity_distribution(db: AsyncSession = Depends(get_db)):
    """Get alert count grouped by severity"""
    result = await db.execute(
        select(Alert.severity, func.count(Alert.id).label("count"))
        .group_by(Alert.severity)
    )
    rows = result.all()

    return {
        "distribution": [
            {"severity": row.severity.value, "count": row.count}
            for row in rows
        ]
    }


@router.get("/recommendations")
async def get_recommendations():
    """Get latest LLM-generated strategy recommendations from Redis"""
    try:
        import redis.asyncio as aioredis
        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        raw = await r.get("tip:recommendations")
        await r.aclose()
        if raw:
            return json.loads(raw)
    except Exception:
        pass
    return {"generated_at": None, "recommendations": [], "context_summary": ""}


@router.post("/recommendations/trigger")
async def trigger_recommendations():
    """Manually trigger a fresh recommendation generation"""
    try:
        from app.tasks.recommendation_tasks import generate_recommendations
        task = generate_recommendations.delay()
        return {"status": "queued", "task_id": task.id}
    except Exception as e:
        return {"status": "error", "detail": str(e)}
