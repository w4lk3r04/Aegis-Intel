"""
Feeds API endpoints
"""
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc

from app.core.database import get_db
from app.models.vulnerability import Vulnerability
from app.models.alert import Alert

router = APIRouter()


def _source_slug(name: str) -> str:
    return "".join(ch.lower() if ch.isalnum() else "-" for ch in name).strip("-")


async def _build_feed_summaries(db: AsyncSession) -> list[dict]:
    summaries: dict[str, dict] = {}

    vuln_rows = (
        await db.execute(
            select(
                Vulnerability.enrichment_data["source"].astext.label("source"),
                func.count(Vulnerability.id).label("vuln_count"),
                func.count(Vulnerability.id).filter(Vulnerability.is_kev == True).label("kev_count"),
                func.max(Vulnerability.created_at).label("last_seen"),
            )
            .group_by("source")
        )
    ).all()

    for row in vuln_rows:
        source = row.source or "Unknown"
        summaries[source] = {
            "id": _source_slug(source),
            "name": source,
            "vulnerability_count": row.vuln_count or 0,
            "alert_count": 0,
            "kev_count": row.kev_count or 0,
            "last_collection": row.last_seen,
        }

    alert_rows = (
        await db.execute(
            select(
                Alert.source_type,
                func.count(Alert.id).label("alert_count"),
                func.max(Alert.created_at).label("last_seen"),
            )
            .group_by(Alert.source_type)
        )
    ).all()

    for row in alert_rows:
        source = row.source_type or "Unknown"
        if source not in summaries:
            summaries[source] = {
                "id": _source_slug(source),
                "name": source,
                "vulnerability_count": 0,
                "alert_count": 0,
                "kev_count": 0,
                "last_collection": row.last_seen,
            }
        summaries[source]["alert_count"] = row.alert_count or 0
        if row.last_seen and (
            summaries[source]["last_collection"] is None
            or row.last_seen > summaries[source]["last_collection"]
        ):
            summaries[source]["last_collection"] = row.last_seen

    feed_items: list[dict] = []
    now = datetime.utcnow()
    for item in summaries.values():
        last_collection = item["last_collection"]
        status = "healthy"
        if not last_collection:
            status = "inactive"
        elif now - last_collection > timedelta(days=2):
            status = "stale"

        feed_items.append(
            {
                "id": item["id"],
                "name": item["name"],
                "status": status,
                "collection_interval_hours": 24,
                "last_collection": last_collection.isoformat() if last_collection else None,
                "next_collection": (
                    (last_collection + timedelta(hours=24)).isoformat() if last_collection else None
                ),
                "vulnerability_count": item["vulnerability_count"],
                "alert_count": item["alert_count"],
                "kev_count": item["kev_count"],
            }
        )

    feed_items.sort(key=lambda x: x["last_collection"] or "", reverse=True)
    return feed_items


@router.get("/")
async def list_feeds(
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db)
):
    """List threat intelligence feeds"""
    feeds = await _build_feed_summaries(db)
    return {
        "feeds": feeds[offset: offset + limit],
        "total": len(feeds),
        "limit": limit,
        "offset": offset,
    }


@router.get("/{feed_id}")
async def get_feed(
    feed_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Get feed by ID"""
    feeds = await _build_feed_summaries(db)
    for feed in feeds:
        if feed["id"] == feed_id:
            return feed
    raise HTTPException(status_code=404, detail="Feed not found")
