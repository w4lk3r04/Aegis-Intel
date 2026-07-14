"""
Dashboard API endpoints — real database queries.
"""
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from datetime import datetime, timedelta
from typing import Optional
import logging
import json

from pydantic import BaseModel

from app.core.database import get_db
from app.models.alert import Alert, AlertSeverity
from app.models.vulnerability import Vulnerability
from app.models.indicator import Indicator
from app.core.config import settings

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/overview")
async def get_dashboard_overview(db: AsyncSession = Depends(get_db)):
    """Real-data dashboard overview: counts and recent high-severity threats."""
    try:
        total_alerts = (await db.execute(select(func.count(Alert.id)))).scalar_one()

        critical_alerts = (await db.execute(
            select(func.count(Alert.id)).where(Alert.severity == AlertSeverity.CRITICAL)
        )).scalar_one()

        high_alerts = (await db.execute(
            select(func.count(Alert.id)).where(Alert.severity == AlertSeverity.HIGH)
        )).scalar_one()

        total_vulns = (await db.execute(select(func.count(Vulnerability.id)))).scalar_one()

        kev_count = (await db.execute(
            select(func.count(Vulnerability.id)).where(Vulnerability.is_kev == True)
        )).scalar_one()

        total_indicators = (await db.execute(select(func.count(Indicator.id)))).scalar_one()

        recent_result = await db.execute(
            select(Alert)
            .where(Alert.severity.in_([AlertSeverity.CRITICAL, AlertSeverity.HIGH]))
            .order_by(desc(Alert.created_at))
            .limit(10)
        )
        recent_threats = recent_result.scalars().all()

        return {
            "total_alerts":          total_alerts,
            "critical_alerts":       critical_alerts,
            "high_alerts":           high_alerts,
            "total_vulnerabilities": total_vulns,
            "kev_count":             kev_count,
            "total_indicators":      total_indicators,
            "active_campaigns":      0,
            "recent_threats": [
                {
                    "id":         str(a.id),
                    "title":      a.title,
                    "severity":   a.severity.value,
                    "status":     a.status.value,
                    "created_at": a.created_at.isoformat(),
                }
                for a in recent_threats
            ],
        }
    except Exception as exc:
        logger.error("Dashboard overview error: %s", exc, exc_info=True)
        return {
            "total_alerts": 0, "critical_alerts": 0, "high_alerts": 0,
            "total_vulnerabilities": 0, "kev_count": 0,
            "total_indicators": 0, "active_campaigns": 0, "recent_threats": [],
        }


@router.get("/threat-timeline")
async def get_threat_timeline(
    days: int = Query(30, ge=1, le=365),
    db: AsyncSession = Depends(get_db),
):
    """Daily alert counts for the last N days."""
    since = datetime.utcnow() - timedelta(days=days)
    try:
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
            "days": days,
            "timeline": [
                {"date": row.day.strftime("%Y-%m-%d"), "count": row.count}
                for row in rows
            ],
        }
    except Exception as exc:
        logger.error("Threat timeline error: %s", exc)
        return {"days": days, "timeline": []}


@router.get("/attack-heatmap")
async def get_attack_heatmap(db: AsyncSession = Depends(get_db)):
    """MITRE ATT&CK technique frequency from alerts and vulnerabilities."""
    technique_counts: dict = {}
    try:
        alert_result = await db.execute(
            select(Alert.mitre_techniques).where(Alert.mitre_techniques != None)
        )
        for (techniques,) in alert_result.all():
            for t in (techniques or []):
                if t:
                    technique_counts[t] = technique_counts.get(t, 0) + 1

        vuln_result = await db.execute(
            select(Vulnerability.mitre_techniques).where(Vulnerability.mitre_techniques != None)
        )
        for (techniques,) in vuln_result.all():
            for t in (techniques or []):
                if t:
                    technique_counts[t] = technique_counts.get(t, 0) + 1

        sorted_techniques = sorted(technique_counts.items(), key=lambda x: x[1], reverse=True)
        return {
            "heatmap": [
                {"technique_id": tid, "count": cnt}
                for tid, cnt in sorted_techniques
            ]
        }
    except Exception as exc:
        logger.error("Attack heatmap error: %s", exc)
        return {"heatmap": []}


@router.get("/severity-distribution")
async def get_severity_distribution(db: AsyncSession = Depends(get_db)):
    """Alert count grouped by severity."""
    try:
        result = await db.execute(
            select(Alert.severity, func.count(Alert.id).label("count"))
            .group_by(Alert.severity)
        )
        return {
            "distribution": [
                {"severity": row.severity.value, "count": row.count}
                for row in result.all()
            ]
        }
    except Exception as exc:
        logger.error("Severity distribution error: %s", exc)
        return {"distribution": []}


@router.get("/recommendations")
async def get_recommendations():
    """Retrieve the latest LLM-generated strategy recommendations from Redis."""
    try:
        import redis.asyncio as aioredis
        r   = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        raw = await r.get("tip:recommendations")
        await r.aclose()
        if raw:
            return json.loads(raw)
    except Exception:
        pass
    return {"generated_at": None, "recommendations": [], "context_summary": ""}


@router.post("/recommendations/trigger")
async def trigger_recommendations():
    """Manually enqueue a recommendation generation task."""
    try:
        from app.tasks.recommendation_tasks import generate_recommendations
        task = generate_recommendations.delay()
        return {"status": "queued", "task_id": task.id}
    except Exception as exc:
        return {"status": "error", "detail": str(exc)}


class StrategyRequest(BaseModel):
    material: Optional[str] = None
    focus: str = "threat intelligence strategy"
    limit: int = 5


@router.post("/strategy/generate")
async def generate_strategy(
    request: StrategyRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Generate a comprehensive SOC L1-accessible threat strategy report.

    Returns both structured JSON and a pre-rendered Markdown document.
    The Markdown is also saved to /app/logs/strategy_reports/ for audit.
    """
    try:
        from app.services.ai.knowledge_retriever import KnowledgeRetriever
        from app.services.ai.llm_analyzer import LLMAnalyzer
        from app.services.ai.markdown_report_builder import MarkdownReportBuilder

        # Phase 3 — Retrieval
        retriever = KnowledgeRetriever()
        evidence_bundle = await retriever.build_context(
            db,
            material=request.material,
            focus=request.focus,
            limit=request.limit,
        )

        # Phase 4 — LLM Generation
        llm = LLMAnalyzer()
        strategy = await llm.generate_strategy(
            material=request.material or "",
            evidence_context=evidence_bundle["context_text"],
            focus=request.focus,
        )

        # Phase 5 — Structured Markdown Output
        builder = MarkdownReportBuilder()
        markdown_report = builder.build(
            strategy=strategy,
            material=request.material or "",
            focus=request.focus,
        )

        return {
            "focus":           request.focus,
            "retrieval":       evidence_bundle,
            "strategy":        strategy,
            "markdown_report": markdown_report,
        }
    except Exception as exc:
        logger.error("Strategy generation failed: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/strategy/generate/download")
async def download_strategy_report(
    request: StrategyRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Generate a strategy report and return it as a downloadable Markdown file.
    """
    from fastapi.responses import Response
    try:
        from app.services.ai.knowledge_retriever import KnowledgeRetriever
        from app.services.ai.llm_analyzer import LLMAnalyzer
        from app.services.ai.markdown_report_builder import MarkdownReportBuilder

        retriever = KnowledgeRetriever()
        evidence_bundle = await retriever.build_context(
            db,
            material=request.material,
            focus=request.focus,
            limit=request.limit,
        )

        llm = LLMAnalyzer()
        strategy = await llm.generate_strategy(
            material=request.material or "",
            evidence_context=evidence_bundle["context_text"],
            focus=request.focus,
        )

        builder = MarkdownReportBuilder()
        markdown_report = builder.build(
            strategy=strategy,
            material=request.material or "",
            focus=request.focus,
        )

        from datetime import datetime
        filename = f"threat_report_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.md"

        return Response(
            content=markdown_report,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except Exception as exc:
        logger.error("Strategy report download failed: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail=str(exc))
