"""
Strategy recommendation task - runs after each feed collection
Uses LLM to correlate findings and generate actionable recommendations
"""
from celery import shared_task
import logging
import asyncio
import json
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


@shared_task(name="app.tasks.recommendation_tasks.generate_recommendations")
def generate_recommendations():
    """Generate strategy recommendations based on latest threat findings"""
    logger.info("Starting strategy recommendation generation")
    asyncio.run(_async_generate_recommendations())
    logger.info("Strategy recommendation generation completed")
    return {"status": "completed"}


async def _async_generate_recommendations():
    from sqlalchemy import select, desc, func
    from app.core.database import AsyncSessionLocal
    from app.models.alert import Alert, AlertSeverity
    from app.models.vulnerability import Vulnerability
    from app.models.indicator import Indicator
    from app.services.ai.llm_analyzer import LLMAnalyzer

    async with AsyncSessionLocal() as db:
        try:
            # Gather recent threat data (last 7 days)
            since = datetime.utcnow() - timedelta(days=7)

            # Top critical/high alerts
            alerts_result = await db.execute(
                select(Alert)
                .where(
                    Alert.severity.in_([AlertSeverity.CRITICAL, AlertSeverity.HIGH]),
                    Alert.created_at >= since
                )
                .order_by(desc(Alert.relevance_score))
                .limit(10)
            )
            recent_alerts = alerts_result.scalars().all()

            # Top KEV vulnerabilities
            kev_result = await db.execute(
                select(Vulnerability)
                .where(Vulnerability.is_kev == True)
                .order_by(desc(Vulnerability.relevance_score))
                .limit(10)
            )
            kev_vulns = kev_result.scalars().all()

            # High relevance vulns (non-KEV)
            vuln_result = await db.execute(
                select(Vulnerability)
                .where(
                    Vulnerability.is_kev == False,
                    Vulnerability.relevance_score >= 50
                )
                .order_by(desc(Vulnerability.relevance_score))
                .limit(10)
            )
            high_vulns = vuln_result.scalars().all()

            # Count indicators
            ioc_count = (await db.execute(select(func.count(Indicator.id)))).scalar_one()

            # Collect MITRE techniques across all alerts
            all_techniques: set = set()
            for alert in recent_alerts:
                for t in (alert.mitre_techniques or []):
                    all_techniques.add(t)

            # Build context summary for LLM
            context_lines = [
                f"Threat Intelligence Summary (last 7 days):",
                f"- Recent critical/high alerts: {len(recent_alerts)}",
                f"- CISA KEV vulnerabilities: {len(kev_vulns)}",
                f"- High-relevance vulnerabilities: {len(high_vulns)}",
                f"- Total IOCs tracked: {ioc_count}",
                f"- MITRE ATT&CK techniques observed: {', '.join(sorted(all_techniques)) or 'None'}",
            ]

            if recent_alerts:
                context_lines.append("\nTop threats:")
                for a in recent_alerts[:5]:
                    context_lines.append(f"  - [{a.severity.value.upper()}] {a.title}")

            if kev_vulns:
                context_lines.append("\nActive CISA KEV vulnerabilities:")
                for v in kev_vulns[:5]:
                    score = f"CVSS {v.cvss_score:.1f}" if v.cvss_score else "no CVSS"
                    context_lines.append(f"  - {v.cve_id} ({score}): {v.title[:80]}")

            context = "\n".join(context_lines)

            # Generate recommendations via LLM
            llm = LLMAnalyzer()
            recommendations = await _query_recommendations(llm, context)

            # Persist to Redis so the dashboard can retrieve them
            await _store_recommendations(recommendations, context)

        except Exception as e:
            logger.error(f"Recommendation generation failed: {e}", exc_info=True)


async def _query_recommendations(llm, context: str) -> list:
    """Ask the LLM to generate prioritised strategy recommendations"""
    prompt = f"""You are a senior cybersecurity strategist. Based on the following threat intelligence summary, 
generate exactly 5 prioritised, actionable security recommendations for the organisation.

For each recommendation, respond with a JSON object on a single line with these fields:
- priority: 1-5 (1 = highest)
- category: one of [Patching, Detection, Hardening, Awareness, Incident Response]
- title: short title (max 10 words)
- action: specific action to take (2-3 sentences)
- rationale: why this is important given the threat data (1-2 sentences)

{context}

Respond with exactly 5 JSON objects, one per line, nothing else:"""

    response = await llm._query_llm(prompt, max_tokens=600)

    recommendations = []
    if response:
        for line in response.strip().split("\n"):
            line = line.strip()
            if line.startswith("{"):
                try:
                    rec = json.loads(line)
                    recommendations.append(rec)
                except json.JSONDecodeError:
                    continue

    # Fallback if LLM didn't return valid JSON
    if not recommendations:
        recommendations = _fallback_recommendations(context)

    return recommendations[:5]


def _fallback_recommendations(context: str) -> list:
    """Static fallback when LLM fails"""
    return [
        {
            "priority": 1,
            "category": "Patching",
            "title": "Apply patches for CISA KEV vulnerabilities",
            "action": "Immediately patch all systems affected by vulnerabilities listed in the CISA Known Exploited Vulnerabilities catalog. Prioritise internet-facing systems.",
            "rationale": "KEV vulnerabilities are actively exploited in the wild and pose immediate risk."
        },
        {
            "priority": 2,
            "category": "Detection",
            "title": "Update detection rules for new IOCs",
            "action": "Import newly collected IOCs into your SIEM and EDR. Create alerting rules for IP addresses, domains, and file hashes observed in recent feeds.",
            "rationale": "Timely IOC ingestion reduces attacker dwell time significantly."
        },
        {
            "priority": 3,
            "category": "Hardening",
            "title": "Review exposed attack surface",
            "action": "Audit internet-facing services and disable unnecessary ones. Ensure all admin interfaces require MFA.",
            "rationale": "High-severity vulnerabilities observed target externally exposed services."
        },
        {
            "priority": 4,
            "category": "Incident Response",
            "title": "Validate incident response playbooks",
            "action": "Review and update IR playbooks for ransomware and exploitation scenarios based on current threat actor TTPs.",
            "rationale": "Ransomware activity has been detected in recent threat intelligence feeds."
        },
        {
            "priority": 5,
            "category": "Awareness",
            "title": "Brief security team on active threats",
            "action": "Circulate a threat brief to the security operations team covering the top 5 active threats and indicators from this collection cycle.",
            "rationale": "Team awareness of current threats improves detection and response speed."
        }
    ]


async def _store_recommendations(recommendations: list, context_summary: str):
    """Store recommendations in Redis for the dashboard to read"""
    import redis.asyncio as aioredis
    from app.core.config import settings

    try:
        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        payload = json.dumps({
            "generated_at": datetime.utcnow().isoformat(),
            "recommendations": recommendations,
            "context_summary": context_summary,
        })
        # Store with 25-hour TTL (refreshed every 6 hours by Celery beat)
        await r.setex("tip:recommendations", 90000, payload)
        await r.aclose()
        logger.info(f"Stored {len(recommendations)} recommendations in Redis")
    except Exception as e:
        logger.error(f"Failed to store recommendations: {e}")
