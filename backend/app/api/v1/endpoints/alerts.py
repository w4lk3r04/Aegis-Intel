"""
Alerts API endpoints — real database queries.
"""
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from typing import Optional
import uuid
import logging

from app.core.database import get_db
from app.models.alert import Alert, AlertSeverity, AlertStatus

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/stats/summary")
async def get_alert_stats(db: AsyncSession = Depends(get_db)):
    """Alert counts grouped by severity and status, plus recent critical alerts."""
    try:
        total = (await db.execute(select(func.count(Alert.id)))).scalar_one()

        sev_result = await db.execute(
            select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)
        )
        by_severity = {row[0].value: row[1] for row in sev_result.all()}

        status_result = await db.execute(
            select(Alert.status, func.count(Alert.id)).group_by(Alert.status)
        )
        by_status = {row[0].value: row[1] for row in status_result.all()}

        recent_result = await db.execute(
            select(Alert)
            .where(Alert.severity == AlertSeverity.CRITICAL)
            .order_by(desc(Alert.created_at))
            .limit(5)
        )
        recent_critical = [_serialize_alert(a) for a in recent_result.scalars().all()]

        return {
            "total":           total,
            "by_severity":     by_severity,
            "by_status":       by_status,
            "recent_critical": recent_critical,
        }
    except Exception as exc:
        logger.error("Failed to get alert stats: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve alert stats")


@router.get("/")
async def list_alerts(
    severity: Optional[AlertSeverity] = None,
    status:   Optional[AlertStatus]   = None,
    limit:    int = Query(50, ge=1, le=100),
    offset:   int = Query(0, ge=0),
    db:       AsyncSession = Depends(get_db),
):
    """List alerts with optional severity/status filters and pagination."""
    try:
        query       = select(Alert).order_by(desc(Alert.created_at))
        count_query = select(func.count(Alert.id))

        if severity:
            query       = query.where(Alert.severity == severity)
            count_query = count_query.where(Alert.severity == severity)
        if status:
            query       = query.where(Alert.status == status)
            count_query = count_query.where(Alert.status == status)

        total  = (await db.execute(count_query)).scalar_one()
        result = await db.execute(query.offset(offset).limit(limit))
        alerts = result.scalars().all()

        return {
            "alerts": [_serialize_alert(a) for a in alerts],
            "total":  total,
            "limit":  limit,
            "offset": offset,
        }
    except Exception as exc:
        logger.error("Failed to list alerts: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve alerts")


@router.get("/{alert_id}")
async def get_alert(alert_id: str, db: AsyncSession = Depends(get_db)):
    """Retrieve a single alert by UUID."""
    try:
        alert_uuid = uuid.UUID(alert_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid alert ID format")

    try:
        result = await db.execute(select(Alert).where(Alert.id == alert_uuid))
        alert  = result.scalar_one_or_none()
    except Exception as exc:
        logger.error("DB error fetching alert %s: %s", alert_id, exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve alert")

    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _serialize_alert(alert)


@router.patch("/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    status:   AlertStatus,
    db:       AsyncSession = Depends(get_db),
):
    """Update the status of an alert."""
    try:
        alert_uuid = uuid.UUID(alert_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid alert ID format")

    try:
        result = await db.execute(select(Alert).where(Alert.id == alert_uuid))
        alert  = result.scalar_one_or_none()
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert.status = status
        await db.commit()
        return _serialize_alert(alert)
    except HTTPException:
        raise
    except Exception as exc:
        await db.rollback()
        logger.error("Failed to update alert %s: %s", alert_id, exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update alert status")


def _serialize_alert(alert: Alert) -> dict:
    return {
        "id":                  str(alert.id),
        "title":               alert.title,
        "description":         alert.description,
        "severity":            alert.severity.value,
        "status":              alert.status.value,
        "relevance_score":     alert.relevance_score,
        "source_type":         alert.source_type,
        "mitre_techniques":    alert.mitre_techniques    or [],
        "affected_assets":     alert.affected_assets     or [],
        "recommended_actions": alert.recommended_actions or [],
        "notified_via_email":  alert.notified_via_email,
        "notified_via_slack":  alert.notified_via_slack,
        "metadata":            alert.alert_metadata      or {},
        "created_at":          alert.created_at.isoformat(),
        "updated_at":          alert.updated_at.isoformat(),
    }
