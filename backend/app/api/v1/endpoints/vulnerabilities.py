"""
Vulnerabilities API endpoints — real database queries.
"""
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from typing import Optional
import logging

from app.core.database import get_db
from app.models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/stats/summary")
async def get_vulnerability_stats(db: AsyncSession = Depends(get_db)):
    """Vulnerability counts: total, KEV, and breakdown by severity."""
    try:
        total = (await db.execute(select(func.count(Vulnerability.id)))).scalar_one()

        kev_count = (await db.execute(
            select(func.count(Vulnerability.id)).where(Vulnerability.is_kev == True)
        )).scalar_one()

        sev_result = await db.execute(
            select(Vulnerability.severity, func.count(Vulnerability.id))
            .group_by(Vulnerability.severity)
        )
        by_severity = {row[0]: row[1] for row in sev_result.all() if row[0]}

        return {"total": total, "kev_count": kev_count, "by_severity": by_severity}
    except Exception as exc:
        logger.error("Failed to get vulnerability stats: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve vulnerability stats")


@router.get("/")
async def list_vulnerabilities(
    severity: Optional[str]  = None,
    is_kev:   Optional[bool] = None,
    limit:    int = Query(50, ge=1, le=100),
    offset:   int = Query(0, ge=0),
    db:       AsyncSession = Depends(get_db),
):
    """List vulnerabilities with optional severity/is_kev filters and pagination."""
    try:
        query       = select(Vulnerability).order_by(desc(Vulnerability.created_at))
        count_query = select(func.count(Vulnerability.id))

        if severity:
            query       = query.where(Vulnerability.severity == severity)
            count_query = count_query.where(Vulnerability.severity == severity)
        if is_kev is not None:
            query       = query.where(Vulnerability.is_kev == is_kev)
            count_query = count_query.where(Vulnerability.is_kev == is_kev)

        total  = (await db.execute(count_query)).scalar_one()
        result = await db.execute(query.offset(offset).limit(limit))
        vulns  = result.scalars().all()

        return {
            "vulnerabilities": [_serialize_vuln(v) for v in vulns],
            "total":  total,
            "limit":  limit,
            "offset": offset,
        }
    except Exception as exc:
        logger.error("Failed to list vulnerabilities: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve vulnerabilities")


@router.get("/{cve_id}")
async def get_vulnerability(cve_id: str, db: AsyncSession = Depends(get_db)):
    """Retrieve a single vulnerability by CVE ID."""
    try:
        result = await db.execute(
            select(Vulnerability).where(Vulnerability.cve_id == cve_id)
        )
        vuln = result.scalar_one_or_none()
    except Exception as exc:
        logger.error("DB error fetching CVE %s: %s", cve_id, exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to retrieve vulnerability")

    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _serialize_vuln(vuln)


def _serialize_vuln(v: Vulnerability) -> dict:
    return {
        "id":                str(v.id),
        "cve_id":            v.cve_id,
        "title":             v.title,
        "description":       v.description,
        "cvss_score":        v.cvss_score,
        "cvss_vector":       v.cvss_vector,
        "severity":          v.severity,
        "epss_score":        v.epss_score,
        "is_kev":            v.is_kev,
        "kev_date_added":    v.kev_date_added.isoformat()  if v.kev_date_added  else None,
        "affected_products": v.affected_products or [],
        "affected_vendors":  v.affected_vendors  or [],
        "cwe_ids":           v.cwe_ids           or [],
        "mitre_techniques":  v.mitre_techniques  or [],
        "exploits":          v.exploits          or [],
        "relevance_score":   v.relevance_score,
        "business_impact":   v.business_impact,
        "published_date":    v.published_date.isoformat()  if v.published_date  else None,
        "modified_date":     v.modified_date.isoformat()   if v.modified_date   else None,
        "created_at":        v.created_at.isoformat(),
    }
