"""
Reports API endpoints
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from typing import Optional
from datetime import datetime, timedelta
import uuid

from app.core.database import get_db
from app.models.report import Report, ReportType
from app.models.alert import Alert, AlertSeverity
from app.models.vulnerability import Vulnerability
from app.models.indicator import Indicator

router = APIRouter()


def _serialize_report(report: Report) -> dict:
    return {
        "id": str(report.id),
        "title": report.title,
        "report_type": report.report_type.value,
        "executive_summary": report.executive_summary,
        "content": report.content,
        "start_date": report.start_date.isoformat() if report.start_date else None,
        "end_date": report.end_date.isoformat() if report.end_date else None,
        "key_findings": report.key_findings,
        "recommendations": report.recommendations,
        "statistics": report.statistics,
        "created_at": report.created_at.isoformat(),
        "source": "report-table",
    }


async def _compute_live_stats(db: AsyncSession, since: datetime) -> dict:
    total_alerts = (
        await db.execute(select(func.count(Alert.id)).where(Alert.created_at >= since))
    ).scalar_one()
    critical_alerts = (
        await db.execute(
            select(func.count(Alert.id)).where(
                Alert.created_at >= since,
                Alert.severity == AlertSeverity.CRITICAL,
            )
        )
    ).scalar_one()
    high_alerts = (
        await db.execute(
            select(func.count(Alert.id)).where(
                Alert.created_at >= since,
                Alert.severity == AlertSeverity.HIGH,
            )
        )
    ).scalar_one()
    vulnerabilities = (
        await db.execute(select(func.count(Vulnerability.id)).where(Vulnerability.created_at >= since))
    ).scalar_one()
    kev_count = (
        await db.execute(
            select(func.count(Vulnerability.id)).where(
                Vulnerability.created_at >= since,
                Vulnerability.is_kev == True,
            )
        )
    ).scalar_one()
    indicators = (
        await db.execute(select(func.count(Indicator.id)).where(Indicator.created_at >= since))
    ).scalar_one()

    return {
        "window_start": since.isoformat(),
        "window_end": datetime.utcnow().isoformat(),
        "alerts_total": total_alerts,
        "alerts_critical": critical_alerts,
        "alerts_high": high_alerts,
        "vulnerabilities_total": vulnerabilities,
        "vulnerabilities_kev": kev_count,
        "indicators_total": indicators,
    }


async def _build_live_report(db: AsyncSession) -> dict:
    since = datetime.utcnow() - timedelta(days=1)
    stats = await _compute_live_stats(db, since)
    findings = [
        f"{stats['alerts_total']} alerts were generated in the last 24 hours.",
        f"{stats['vulnerabilities_total']} vulnerabilities were ingested, including {stats['vulnerabilities_kev']} CISA KEV items.",
        f"{stats['indicators_total']} indicators were collected in the same period.",
    ]
    recommendations = [
        "Prioritize remediation of KEV-listed vulnerabilities first.",
        "Review and close high-severity alerts older than 24 hours.",
        "Push newly observed indicators to detection tooling after validation.",
    ]
    return {
        "id": "live-24h-posture",
        "title": "Live 24-Hour Threat Posture",
        "report_type": "daily",
        "executive_summary": "Automatically generated posture summary from collected feed data.",
        "content": "\n".join(findings),
        "start_date": stats["window_start"],
        "end_date": stats["window_end"],
        "key_findings": findings,
        "recommendations": recommendations,
        "statistics": stats,
        "created_at": datetime.utcnow().isoformat(),
        "source": "live-derived",
    }


@router.get("/")
async def list_reports(
    report_type: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db)
):
    """List threat intelligence reports"""
    query = select(Report).order_by(desc(Report.created_at))
    if report_type:
        try:
            parsed = ReportType(report_type.lower())
            query = query.where(Report.report_type == parsed)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid report_type")

    reports = (await db.execute(query)).scalars().all()
    items = [_serialize_report(r) for r in reports]
    items.insert(0, await _build_live_report(db))

    return {
        "reports": items[offset: offset + limit],
        "total": len(items),
        "limit": limit,
        "offset": offset,
    }


@router.get("/{report_id}")
async def get_report(
    report_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Get report by ID"""
    if report_id == "live-24h-posture":
        return await _build_live_report(db)

    try:
        result = await db.execute(select(Report).where(Report.id == uuid.UUID(report_id)))
    except ValueError:
        raise HTTPException(status_code=404, detail="Report not found")

    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return _serialize_report(report)


@router.post("/generate")
async def generate_report(
    report_type: str,
    start_date: str = None,
    end_date: str = None,
    db: AsyncSession = Depends(get_db)
):
    """Generate a new threat intelligence report"""
    try:
        parsed_type = ReportType(report_type.lower())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report_type")

    now = datetime.utcnow()
    if start_date:
        period_start = datetime.fromisoformat(start_date)
    elif parsed_type == ReportType.DAILY:
        period_start = now - timedelta(days=1)
    elif parsed_type == ReportType.WEEKLY:
        period_start = now - timedelta(days=7)
    elif parsed_type == ReportType.MONTHLY:
        period_start = now - timedelta(days=30)
    else:
        period_start = now - timedelta(days=1)

    period_end = datetime.fromisoformat(end_date) if end_date else now
    stats = await _compute_live_stats(db, period_start)

    findings = [
        f"{stats['alerts_total']} alerts recorded in the selected period.",
        f"{stats['alerts_critical']} critical and {stats['alerts_high']} high alerts require rapid triage.",
        f"{stats['vulnerabilities_total']} vulnerabilities were collected, with {stats['vulnerabilities_kev']} flagged in KEV.",
    ]
    recs = [
        "Patch KEV-listed vulnerabilities with highest urgency.",
        "Validate alert handling SLA for high and critical severities.",
        "Review newly collected indicators for detection rule updates.",
    ]

    report = Report(
        title=f"{parsed_type.value.title()} Threat Intelligence Report",
        report_type=parsed_type,
        executive_summary="Automated report generated from feed collection telemetry.",
        content="\n".join(findings),
        start_date=period_start,
        end_date=period_end,
        key_findings=findings,
        recommendations=recs,
        statistics=stats,
    )
    db.add(report)
    await db.commit()
    await db.refresh(report)

    return {"report": _serialize_report(report)}
