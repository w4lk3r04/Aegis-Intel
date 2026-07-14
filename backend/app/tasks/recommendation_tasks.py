"""
Strategy recommendation task — runs after each feed collection cycle.
"""
from celery import shared_task
import logging
import asyncio
import json
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger(__name__)

RECOMMENDATIONS_DIR = Path("/app/logs/recommendations")


@shared_task(name="app.tasks.recommendation_tasks.generate_recommendations")
def generate_recommendations():
    """Generate strategy recommendations based on the latest threat findings."""
    logger.info("Starting strategy recommendation generation")
    try:
        result = asyncio.run(_async_generate_recommendations())
    except Exception as exc:
        logger.error("Recommendation generation task failed: %s", exc, exc_info=True)
        return {"status": "failed", "error": str(exc)}
    logger.info("Strategy recommendation generation completed")
    return result


async def _async_generate_recommendations() -> dict:
    """Core async logic: query DB, call LLM, store result."""
    from sqlalchemy import select, desc, func
    from app.core.database import AsyncSessionLocal
    from app.models.alert import Alert, AlertSeverity
    from app.models.vulnerability import Vulnerability
    from app.models.indicator import Indicator
    from app.services.ai.llm_analyzer import LLMAnalyzer

    async with AsyncSessionLocal() as db:
        try:
            since = datetime.utcnow() - timedelta(days=7)

            # Recent critical/high alerts
            alerts_result = await db.execute(
                select(Alert)
                .where(
                    Alert.severity.in_([AlertSeverity.CRITICAL, AlertSeverity.HIGH]),
                    Alert.created_at >= since,
                )
                .order_by(desc(Alert.relevance_score))
                .limit(10)
            )
            recent_alerts = alerts_result.scalars().all()

            # CISA KEV vulnerabilities
            kev_result = await db.execute(
                select(Vulnerability)
                .where(Vulnerability.is_kev == True)
                .order_by(desc(Vulnerability.relevance_score))
                .limit(10)
            )
            kev_vulns = kev_result.scalars().all()

            # High-relevance non-KEV vulnerabilities
            vuln_result = await db.execute(
                select(Vulnerability)
                .where(
                    Vulnerability.is_kev == False,
                    Vulnerability.relevance_score >= 60,
                )
                .order_by(desc(Vulnerability.relevance_score))
                .limit(10)
            )
            high_vulns = vuln_result.scalars().all()

            # IOC count
            ioc_count = (await db.execute(select(func.count(Indicator.id)))).scalar_one()

            # Aggregate MITRE techniques
            all_techniques = set()
            for alert in recent_alerts:
                for t in (alert.mitre_techniques or []):
                    all_techniques.add(t)

            # Build context summary
            context_lines = [
                "Threat Intelligence Summary (last 7 days):",
                f"- Recent critical/high alerts: {len(recent_alerts)}",
                f"- CISA KEV vulnerabilities:    {len(kev_vulns)}",
                f"- High-relevance vulns (>=60): {len(high_vulns)}",
                f"- Total IOCs tracked:          {ioc_count}",
                f"- MITRE techniques observed:   {', '.join(sorted(all_techniques)) or 'None'}",
            ]

            if recent_alerts:
                context_lines.append("\nTop threats:")
                for a in recent_alerts[:5]:
                    context_lines.append(f"  - [{a.severity.value.upper()}] {a.title}")

            if kev_vulns:
                context_lines.append("\nActive CISA KEV vulnerabilities:")
                for v in kev_vulns[:5]:
                    score_label = f"CVSS {v.cvss_score:.1f}" if v.cvss_score else "no CVSS"
                    context_lines.append(f"  - {v.cve_id} ({score_label}): {v.title[:80]}")

            if high_vulns:
                context_lines.append("\nOther high-relevance vulnerabilities:")
                for v in high_vulns[:5]:
                    context_lines.append(f"  - {v.cve_id} (score {v.relevance_score}): {v.title[:80]}")

            full_context = "\n".join(context_lines)

            # Generate recommendations via LLM
            llm = LLMAnalyzer()
            recommendations = await _query_recommendations(llm, full_context)

            summary = {
                "generated_at":    datetime.utcnow().isoformat(),
                "recommendations": recommendations,
                "context_summary": full_context,
                "stats": {
                    "recent_alerts":         len(recent_alerts),
                    "kev_vulns":             len(kev_vulns),
                    "high_relevance_vulns":  len(high_vulns),
                    "ioc_count":             ioc_count,
                },
            }

            await _store_recommendations(summary)
            _write_recommendations_file(summary)

            return {
                "status":          "completed",
                "recommendations": len(recommendations),
                "generated_at":    summary["generated_at"],
            }

        except Exception as exc:
            logger.error("Recommendation generation failed: %s", exc, exc_info=True)
            return {"status": "failed", "error": str(exc)}


async def _query_recommendations(llm, context: str) -> list:
    """Ask the LLM to produce 5 prioritised, structured recommendations."""
    prompt = f"""You are a senior cybersecurity strategist. Based on the following threat intelligence summary,
generate exactly 5 prioritised, actionable security recommendations for the organisation.

For each recommendation respond with a JSON object on a single line containing:
- priority: integer 1-5 (1 = highest priority)
- category: one of [Patching, Detection, Hardening, Awareness, Incident Response]
- title: short title, max 10 words
- action: specific action to take (2-3 sentences)
- rationale: why this is important given the threat data (1-2 sentences)

Threat Intelligence Summary:
{context}

Respond with exactly 5 JSON objects, one per line, no other text:"""

    response = await llm._query_llm(prompt, max_tokens=600)
    recommendations = []

    if response:
        for line in response.strip().splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    rec = json.loads(line)
                    recommendations.append(rec)
                except json.JSONDecodeError:
                    continue

    if not recommendations:
        logger.warning("LLM returned no valid recommendations — using fallback")
        recommendations = _fallback_recommendations()

    return recommendations[:5]


def _fallback_recommendations() -> list:
    """Static fallback when LLM is unavailable or returns invalid JSON."""
    return [
        {
            "priority": 1, "category": "Patching",
            "title": "Apply patches for CISA KEV vulnerabilities",
            "action": "Immediately patch all systems affected by vulnerabilities listed in the CISA KEV catalog. Prioritise internet-facing systems.",
            "rationale": "KEV vulnerabilities are actively exploited in the wild and pose immediate risk.",
        },
        {
            "priority": 2, "category": "Detection",
            "title": "Update detection rules for new IOCs",
            "action": "Import newly collected IOCs into your SIEM and EDR. Create alerting rules for IPs, domains, and file hashes from recent feeds.",
            "rationale": "Timely IOC ingestion reduces attacker dwell time significantly.",
        },
        {
            "priority": 3, "category": "Hardening",
            "title": "Review and reduce exposed attack surface",
            "action": "Audit internet-facing services and disable unnecessary ones. Ensure all admin interfaces require MFA.",
            "rationale": "High-severity vulnerabilities observed target externally exposed services.",
        },
        {
            "priority": 4, "category": "Incident Response",
            "title": "Validate incident response playbooks",
            "action": "Review and update IR playbooks for ransomware and exploitation scenarios based on current threat actor TTPs.",
            "rationale": "Ransomware activity has been detected in recent threat intelligence feeds.",
        },
        {
            "priority": 5, "category": "Awareness",
            "title": "Brief security team on active threats",
            "action": "Circulate a threat brief to the security operations team covering the top active threats and indicators from this collection cycle.",
            "rationale": "Team awareness of current threats improves detection and response speed.",
        },
    ]


async def _store_recommendations(summary: dict):
    """Store the recommendation payload in Redis with 25-hour TTL."""
    try:
        import redis.asyncio as aioredis
        from app.core.config import settings

        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        await r.setex("tip:recommendations", 90_000, json.dumps(summary))
        await r.aclose()
        logger.info("Stored %d recommendations in Redis", len(summary.get("recommendations", [])))
    except Exception as exc:
        logger.error("Failed to store recommendations in Redis: %s", exc)


def _write_recommendations_file(summary: dict):
    """Write the recommendation payload to a JSON file."""
    try:
        RECOMMENDATIONS_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
        filepath  = RECOMMENDATIONS_DIR / f"recommendations_{timestamp}.json"
        filepath.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        logger.info("Written recommendations file: %s", filepath)
    except Exception as exc:
        logger.warning("Could not write recommendations file: %s", exc)
