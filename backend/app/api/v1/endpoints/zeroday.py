from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from typing import Optional
import logging
from datetime import datetime, timedelta

from app.core.database import get_db
from app.models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("")
async def get_zero_days(
    severity: Optional[str] = Query(None),
    exploitation: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """List zero-day tracked vulnerabilities — unpatched CVEs with exploitation evidence."""
    try:
        query = select(Vulnerability).order_by(desc(Vulnerability.created_at)).limit(100)
        result = await db.execute(query)
        vulns = result.scalars().all()

        zerodays = []
        for v in vulns:
            exploitation_status = "unknown"
            if getattr(v, 'is_kev', False):
                exploitation_status = "in_wild"
            elif getattr(v, 'epss_score', 0) and v.epss_score > 0.5:
                exploitation_status = "confirmed"

            is_patched = getattr(v, 'is_patched', None)
            if is_patched is None:
                is_patched = False

            zerodays.append({
                "id": str(v.id),
                "cve_id": getattr(v, 'cve_id', None) or getattr(v, 'name', 'Unknown'),
                "title": getattr(v, 'title', None) or getattr(v, 'description', '')[:80],
                "description": getattr(v, 'description', ''),
                "severity": getattr(v, 'severity', 'medium'),
                "cvss_score": getattr(v, 'cvss_score', None),
                "epss_score": getattr(v, 'epss_score', None),
                "exploitation_status": exploitation_status,
                "is_patched": is_patched,
                "is_kev": getattr(v, 'is_kev', False),
                "created_at": getattr(v, 'created_at', datetime.utcnow()).isoformat(),
                "source": getattr(v, 'source', 'unknown'),
            })

        if severity:
            zerodays = [z for z in zerodays if z["severity"] == severity]
        if exploitation:
            zerodays = [z for z in zerodays if z["exploitation_status"] == exploitation]

        return {"total": len(zerodays), "zerodays": zerodays}
    except Exception as exc:
        logger.error(f"Zero-day list error: {exc}")
        return {"total": 0, "zerodays": []}


@router.get("/{cve_id}")
async def get_zero_day_detail(cve_id: str, db: AsyncSession = Depends(get_db)):
    """Get detailed information about a specific zero-day tracked vulnerability."""
    try:
        result = await db.execute(
            select(Vulnerability).where(Vulnerability.cve_id == cve_id)
        )
        v = result.scalar_one_or_none()
        if not v:
            return {"error": "not_found", "detail": f"No vulnerability found for {cve_id}"}

        return {
            "id": str(v.id),
            "cve_id": getattr(v, 'cve_id', cve_id),
            "description": getattr(v, 'description', ''),
            "severity": getattr(v, 'severity', 'medium'),
            "cvss_score": getattr(v, 'cvss_score', None),
            "epss_score": getattr(v, 'epss_score', None),
            "is_kev": getattr(v, 'is_kev', False),
            "is_patched": getattr(v, 'is_patched', False),
            "mitre_techniques": getattr(v, 'mitre_techniques', []),
            "affected_products": getattr(v, 'affected_products', []),
            "references": getattr(v, 'references', []),
            "exploitation_status": "in_wild" if getattr(v, 'is_kev', False) else "unknown",
            "created_at": getattr(v, 'created_at', datetime.utcnow()).isoformat(),
        }
    except Exception as exc:
        logger.error(f"Zero-day detail error for {cve_id}: {exc}")
        return {"error": "server_error", "detail": str(exc)}
