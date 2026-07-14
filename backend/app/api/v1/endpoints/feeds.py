"""
Feeds API endpoints
"""
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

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
            select(Vulnerability.enrichment_data, Vulnerability.is_kev, Vulnerability.created_at)
        )
    ).all()

    for row in vuln_rows:
        enrichment_data = row.enrichment_data or {}
        source = enrichment_data.get("source") or "Unknown"
        summary = summaries.setdefault(
            source,
            {
                "id": _source_slug(source),
                "name": source,
                "vulnerability_count": 0,
                "alert_count": 0,
                "kev_count": 0,
                "last_collection": None,
            },
        )
        summary["vulnerability_count"] += 1
        if row.is_kev:
            summary["kev_count"] += 1
        if row.created_at and (
            summary["last_collection"] is None or row.created_at > summary["last_collection"]
        ):
            summary["last_collection"] = row.created_at

    alert_rows = (await db.execute(select(Alert.source_type, Alert.created_at))).all()

    for row in alert_rows:
        source = row.source_type or "Unknown"
        summary = summaries.setdefault(
            source,
            {
                "id": _source_slug(source),
                "name": source,
                "vulnerability_count": 0,
                "alert_count": 0,
                "kev_count": 0,
                "last_collection": None,
            },
        )
        summary["alert_count"] += 1
        if row.created_at and (
            summary["last_collection"] is None or row.created_at > summary["last_collection"]
        ):
            summary["last_collection"] = row.created_at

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
