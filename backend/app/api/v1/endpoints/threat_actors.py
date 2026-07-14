"""
Threat Actors API endpoints
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
import re
import uuid

from app.core.database import get_db
from app.models.threat_actor import ThreatActor
from app.models.alert import Alert

router = APIRouter()


def _serialize_actor(actor: ThreatActor) -> dict:
    return {
        "id": str(actor.id),
        "name": actor.name,
        "aliases": actor.aliases,
        "description": actor.description,
        "origin_country": actor.origin_country,
        "target_countries": actor.target_countries,
        "target_industries": actor.target_industries,
        "mitre_techniques": actor.mitre_techniques,
        "first_seen": actor.first_seen.isoformat() if actor.first_seen else None,
        "last_seen": actor.last_seen.isoformat() if actor.last_seen else None,
        "source": "threat-actors-table",
    }


def _slug(value: str) -> str:
    return "".join(ch.lower() if ch.isalnum() else "-" for ch in value).strip("-")


async def _derived_actors(db: AsyncSession) -> list[dict]:
    rows = (
        await db.execute(
            select(
                Alert.source_type,
                func.count(Alert.id).label("alert_count"),
                func.min(Alert.created_at).label("first_seen"),
                func.max(Alert.created_at).label("last_seen"),
            )
            .where(Alert.source_type.is_not(None))
            .group_by(Alert.source_type)
            .order_by(desc("alert_count"))
        )
    ).all()

    derived = [
        {
            "id": f"derived-{_slug(row.source_type)}",
            "name": row.source_type,
            "aliases": [],
            "description": f"Observed threat activity source with {row.alert_count} correlated alerts.",
            "origin_country": None,
            "target_countries": [],
            "target_industries": [],
            "mitre_techniques": [],
            "first_seen": row.first_seen.isoformat() if row.first_seen else None,
            "last_seen": row.last_seen.isoformat() if row.last_seen else None,
            "source": "derived-from-alerts",
        }
        for row in rows
        if row.source_type
    ]

    # Add explicit ransomware group names seen in alert descriptions.
    alert_rows = (
        await db.execute(select(Alert.description).where(Alert.description.is_not(None)).limit(300))
    ).scalars().all()
    group_pattern = re.compile(r"([A-Za-z0-9._ -]+)\s+ransomware\s+group", re.IGNORECASE)
    group_names = set()
    for description in alert_rows:
        match = group_pattern.search(description or "")
        if match:
            group_names.add(match.group(1).strip())

    existing_names = {actor["name"].lower() for actor in derived}
    for group_name in sorted(group_names):
        if group_name.lower() in existing_names:
            continue
        derived.append(
            {
                "id": f"derived-ransomware-{_slug(group_name)}",
                "name": group_name,
                "aliases": [],
                "description": "Ransomware group name inferred from collected ransomware incident alerts.",
                "origin_country": None,
                "target_countries": [],
                "target_industries": [],
                "mitre_techniques": [],
                "first_seen": None,
                "last_seen": None,
                "source": "derived-from-ransomware-alerts",
            }
        )

    return derived


@router.get("/")
async def list_threat_actors(
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db)
):
    """List threat actors"""
    model_rows = (
        await db.execute(select(ThreatActor).order_by(desc(ThreatActor.updated_at)))
    ).scalars().all()
    actors = [_serialize_actor(a) for a in model_rows]
    actors.extend(await _derived_actors(db))

    return {
        "threat_actors": actors[offset: offset + limit],
        "total": len(actors),
        "limit": limit,
        "offset": offset,
    }


@router.get("/{actor_id}")
async def get_threat_actor(
    actor_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Get threat actor by ID"""
    try:
        result = await db.execute(select(ThreatActor).where(ThreatActor.id == uuid.UUID(actor_id)))
        actor = result.scalar_one_or_none()
        if actor:
            return _serialize_actor(actor)
    except ValueError:
        pass

    derived = await _derived_actors(db)
    for actor in derived:
        if actor["id"] == actor_id:
            return actor

    raise HTTPException(status_code=404, detail="Threat actor not found")
