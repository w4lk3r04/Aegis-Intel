"""
Campaigns API endpoints
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
import uuid

from app.core.database import get_db
from app.models.campaign import Campaign
from app.models.alert import Alert

router = APIRouter()


def _campaign_from_model(campaign: Campaign) -> dict:
    return {
        "id": str(campaign.id),
        "name": campaign.name,
        "description": campaign.description,
        "threat_actors": campaign.threat_actors,
        "target_countries": campaign.target_countries,
        "target_industries": campaign.target_industries,
        "mitre_techniques": campaign.mitre_techniques,
        "first_seen": campaign.first_seen.isoformat() if campaign.first_seen else None,
        "last_seen": campaign.last_seen.isoformat() if campaign.last_seen else None,
        "source": "campaign-table",
    }


async def _derived_campaigns(db: AsyncSession) -> list[dict]:
    rows = (
        await db.execute(
            select(
                Alert.source_type,
                func.count(Alert.id).label("alert_count"),
                func.max(Alert.created_at).label("last_seen"),
                func.min(Alert.created_at).label("first_seen"),
            )
            .where(Alert.source_type.is_not(None))
            .group_by(Alert.source_type)
            .order_by(desc("alert_count"))
        )
    ).all()

    derived: list[dict] = []
    for row in rows:
        source = row.source_type
        if not source:
            continue
        slug = "".join(ch.lower() if ch.isalnum() else "-" for ch in source).strip("-")
        derived.append(
            {
                "id": f"derived-{slug}",
                "name": f"{source} Activity Campaign",
                "description": f"Operational campaign view built from {row.alert_count} alerts produced by {source}.",
                "threat_actors": [source],
                "target_countries": [],
                "target_industries": [],
                "mitre_techniques": [],
                "first_seen": row.first_seen.isoformat() if row.first_seen else None,
                "last_seen": row.last_seen.isoformat() if row.last_seen else None,
                "source": "derived-from-alerts",
            }
        )

    return derived


@router.get("/")
async def list_campaigns(
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db)
):
    """List threat campaigns"""
    model_rows = (
        await db.execute(select(Campaign).order_by(desc(Campaign.updated_at)))
    ).scalars().all()
    campaigns = [_campaign_from_model(c) for c in model_rows]
    campaigns.extend(await _derived_campaigns(db))

    return {
        "campaigns": campaigns[offset: offset + limit],
        "total": len(campaigns),
        "limit": limit,
        "offset": offset,
    }


@router.get("/{campaign_id}")
async def get_campaign(
    campaign_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Get campaign by ID"""
    try:
        result = await db.execute(select(Campaign).where(Campaign.id == uuid.UUID(campaign_id)))
        campaign = result.scalar_one_or_none()
        if campaign:
            return _campaign_from_model(campaign)
    except ValueError:
        pass

    derived = await _derived_campaigns(db)
    for campaign in derived:
        if campaign["id"] == campaign_id:
            return campaign

    raise HTTPException(status_code=404, detail="Campaign not found")
