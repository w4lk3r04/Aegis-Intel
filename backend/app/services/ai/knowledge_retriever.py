"""
Knowledge retriever for RAG-based threat intelligence context building.

Phase 3 — Retrieval Analysis (per QUICKSTART.md development loop):
  Sources queried: DB alerts, KEV vulns, high-relevance vulns, IOCs, MITRE techniques.
  Principle: never send unnecessary context to the LLM — return only ranked evidence.
"""
from typing import Dict, Any, List
import logging

logger = logging.getLogger(__name__)


class KnowledgeRetriever:
    """
    Build rich, ranked evidence bundles from the threat intelligence database
    to support RAG-based LLM prompts.
    """

    async def build_context(
        self,
        db,
        material: str = None,
        focus: str = "threat intelligence",
        limit: int = 5,
    ) -> Dict[str, Any]:
        """
        Retrieve relevant context from PostgreSQL.

        Returns
        -------
        dict with keys:
          context_text    — formatted evidence string sent to the LLM
          evidence_items  — raw list of evidence dicts (for audit / display)
          evidence_count  — total evidence items retrieved
          focus           — the requested focus
        """
        try:
            from sqlalchemy import select, desc
            from app.models.vulnerability import Vulnerability
            from app.models.alert import Alert, AlertSeverity
            from app.models.indicator import Indicator

            evidence_items: List[Dict] = []
            sections: List[str] = []

            # ── 1. Recent CRITICAL and HIGH alerts ──────────────────────────
            alert_result = await db.execute(
                select(Alert)
                .where(Alert.severity.in_([AlertSeverity.CRITICAL, AlertSeverity.HIGH]))
                .order_by(desc(Alert.created_at))
                .limit(limit)
            )
            alerts = alert_result.scalars().all()

            if alerts:
                lines = ["RECENT CRITICAL/HIGH ALERTS:"]
                for a in alerts:
                    techniques = ", ".join(a.mitre_techniques or []) or "None identified"
                    lines.append(
                        f"  [{a.severity.value.upper()}] {a.title}\n"
                        f"    Relevance: {a.relevance_score}/100 | MITRE: {techniques}\n"
                        f"    Summary: {(a.description or '')[:200]}"
                    )
                    evidence_items.append({
                        "type": "alert",
                        "severity": a.severity.value,
                        "title": a.title,
                        "relevance_score": a.relevance_score,
                        "mitre_techniques": a.mitre_techniques or [],
                        "description": a.description or "",
                        "why_relevant": f"Active {a.severity.value} alert with score {a.relevance_score}/100",
                    })
                sections.append("\n".join(lines))

            # ── 2. CISA KEV vulnerabilities (actively exploited) ─────────────
            kev_result = await db.execute(
                select(Vulnerability)
                .where(Vulnerability.is_kev == True)
                .order_by(desc(Vulnerability.relevance_score))
                .limit(limit)
            )
            kev_vulns = kev_result.scalars().all()

            if kev_vulns:
                lines = ["ACTIVELY EXPLOITED VULNERABILITIES (CISA KEV):"]
                for v in kev_vulns:
                    cvss_label = f"CVSS {v.cvss_score:.1f}" if v.cvss_score else "CVSS N/A"
                    severity_label = v.severity or "Unknown"
                    techniques = ", ".join(v.mitre_techniques or []) or "None"
                    lines.append(
                        f"  {v.cve_id} | {cvss_label} | Severity: {severity_label}\n"
                        f"    Title: {v.title[:100]}\n"
                        f"    MITRE: {techniques}\n"
                        f"    Impact: {(v.business_impact or '')[:150]}"
                    )
                    evidence_items.append({
                        "type": "kev_vulnerability",
                        "cve_id": v.cve_id,
                        "title": v.title,
                        "cvss_score": v.cvss_score,
                        "severity": severity_label,
                        "mitre_techniques": v.mitre_techniques or [],
                        "business_impact": v.business_impact or "",
                        "why_relevant": "Listed in CISA Known Exploited Vulnerabilities — active exploitation confirmed",
                    })
                sections.append("\n".join(lines))

            # ── 3. High-relevance non-KEV vulnerabilities ────────────────────
            vuln_result = await db.execute(
                select(Vulnerability)
                .where(
                    Vulnerability.is_kev == False,
                    Vulnerability.relevance_score >= 50,
                )
                .order_by(desc(Vulnerability.relevance_score))
                .limit(limit)
            )
            high_vulns = vuln_result.scalars().all()

            if high_vulns:
                lines = ["HIGH-RELEVANCE VULNERABILITIES (score >= 50):"]
                for v in high_vulns:
                    cvss_label = f"CVSS {v.cvss_score:.1f}" if v.cvss_score else "CVSS N/A"
                    lines.append(
                        f"  {v.cve_id} | {cvss_label} | Relevance: {v.relevance_score}/100\n"
                        f"    Title: {v.title[:100]}\n"
                        f"    Description: {(v.description or '')[:150]}"
                    )
                    evidence_items.append({
                        "type": "vulnerability",
                        "cve_id": v.cve_id,
                        "title": v.title,
                        "cvss_score": v.cvss_score,
                        "relevance_score": v.relevance_score,
                        "description": v.description or "",
                        "why_relevant": f"High relevance score {v.relevance_score}/100 to current org profile",
                    })
                sections.append("\n".join(lines))

            # ── 4. Recent IOCs ───────────────────────────────────────────────
            ioc_result = await db.execute(
                select(Indicator)
                .order_by(desc(Indicator.last_seen))
                .limit(limit)
            )
            iocs = ioc_result.scalars().all()

            if iocs:
                lines = ["RECENT INDICATORS OF COMPROMISE (IOCs):"]
                for i in iocs:
                    lines.append(
                        f"  [{i.type.value}] {i.value} "
                        f"| Confidence: {i.confidence}% "
                        f"| Last seen: {i.last_seen.strftime('%Y-%m-%d') if i.last_seen else 'N/A'}"
                    )
                    evidence_items.append({
                        "type": "ioc",
                        "ioc_type": i.type.value,
                        "value": i.value,
                        "confidence": i.confidence,
                        "why_relevant": "Active IOC from recent threat intelligence feeds",
                    })
                sections.append("\n".join(lines))

            context_text = "\n\n".join(sections) if sections else "No supporting evidence found in the database."

            return {
                "context_text":   context_text,
                "evidence_items": evidence_items,
                "evidence_count": len(evidence_items),
                "focus":          focus,
            }

        except Exception as exc:
            logger.error("Knowledge retriever failed: %s", exc, exc_info=True)
            return {
                "context_text":   "Evidence retrieval failed — proceeding with submitted material only.",
                "evidence_items": [],
                "evidence_count": 0,
                "focus":          focus,
            }
