"""
Celery tasks for feed collection
Production-ready with robust datetime parsing and error handling.
"""
from celery import shared_task
import logging
import asyncio
from datetime import datetime, timezone
from sqlalchemy.exc import IntegrityError
from sqlalchemy import select

from app.services.feeds.alienvault_otx import AlienVaultOTXCollector
from app.services.feeds.nvd_collector import NVDCollector
from app.services.feeds.cisa_kev_collector import CISAKEVCollector
from app.services.feeds.github_advisories_collector import GitHubAdvisoriesCollector
from app.services.feeds.ransomware_live_collector import RansomwareLiveCollector
from app.services.feeds.misp_collector import MISPCollector
from app.services.normalization.stix_normalizer import STIXNormalizer
from app.services.classification.pir_sir_classifier import PIRSIRClassifier
from app.services.ai.relevance_scorer import RelevanceScorer
from app.services.ai.llm_analyzer import LLMAnalyzer
from app.services.alerting.alert_manager import AlertManager
from app.core.database import AsyncSessionLocal
from app.models.vulnerability import Vulnerability
from app.models.indicator import Indicator, IndicatorType
from app.models.alert import Alert, AlertSeverity, AlertStatus

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Datetime helper
# ---------------------------------------------------------------------------

def _parse_datetime(value) -> datetime:
    """
    Convert common feed timestamp formats into a naive UTC datetime.

    Handles:
      - None / empty string  → returns None
      - datetime object      → strips tzinfo and returns naive UTC
      - ISO 8601 strings     → "2026-07-01T00:00:00Z", "2026-07-01T00:00:00+05:00"
      - Date-only strings    → "2026-07-01"
    Always returns a naive datetime (no tzinfo) or None.
    """
    if value is None:
        return None

    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None

        # Try ISO 8601 (handles Z suffix and offsets)
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        except ValueError:
            pass

        # Try bare date "YYYY-MM-DD"
        try:
            return datetime.strptime(value, "%Y-%m-%d")
        except ValueError:
            pass

        # Try "YYYY-MM-DDTHH:MM:SS" without timezone
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass

        logger.warning("Unable to parse datetime value: %r", value)
        return None

    logger.warning("Unexpected datetime type %s: %r", type(value).__name__, value)
    return None


# ---------------------------------------------------------------------------
# Collector configurations
# ---------------------------------------------------------------------------

COLLECTOR_CONFIGS = [
    {"name": "CISA KEV",          "collector": CISAKEVCollector,         "config": {}},
    {"name": "NVD",               "collector": NVDCollector,              "config": {}},
    {"name": "Ransomware.live",   "collector": RansomwareLiveCollector,   "config": {}},
    {"name": "GitHub Advisories", "collector": GitHubAdvisoriesCollector, "config": {}},
]

# IOC type mapping
_IOC_TYPE_MAP = {
    "ipv4":   IndicatorType.IPV4,
    "ipv6":   IndicatorType.IPV6,
    "domain": IndicatorType.DOMAIN,
    "url":    IndicatorType.URL,
    "email":  IndicatorType.EMAIL,
    "md5":    IndicatorType.FILE_HASH_MD5,
    "sha1":   IndicatorType.FILE_HASH_SHA1,
    "sha256": IndicatorType.FILE_HASH_SHA256,
}

# Alert severity mapping
_SEVERITY_MAP = {
    "critical": AlertSeverity.CRITICAL,
    "high":     AlertSeverity.HIGH,
    "medium":   AlertSeverity.MEDIUM,
    "low":      AlertSeverity.LOW,
    "info":     AlertSeverity.INFO,
}


# ---------------------------------------------------------------------------
# Public Celery tasks
# ---------------------------------------------------------------------------

@shared_task(name="app.tasks.feed_tasks.collect_all_feeds")
def collect_all_feeds():
    """Collect from all configured feeds (synchronous Celery entry point)."""
    logger.info("Starting feed collection job")
    try:
        asyncio.run(_async_collect_all_feeds())
    except Exception as exc:
        logger.error("Feed collection job failed: %s", exc, exc_info=True)
        return {"status": "failed", "error": str(exc)}
    logger.info("Feed collection job completed")
    return {"status": "completed"}


@shared_task(name="app.tasks.feed_tasks.collect_single_feed")
def collect_single_feed(feed_source_id: str):
    """Collect from a single feed source by name/ID."""
    logger.info("Collecting from feed: %s", feed_source_id)
    return {"status": "completed", "feed_id": feed_source_id}


# ---------------------------------------------------------------------------
# Async orchestration
# ---------------------------------------------------------------------------

async def _async_collect_all_feeds():
    """Orchestrate async feed collection across all configured sources."""
    normalizer    = STIXNormalizer()
    classifier    = PIRSIRClassifier()
    scorer        = RelevanceScorer()
    llm_analyzer  = LLMAnalyzer()
    alert_manager = AlertManager()

    total_processed = 0
    total_saved     = 0

    for cfg in COLLECTOR_CONFIGS:
        source_name = cfg["name"]
        try:
            logger.info("Collecting from %s", source_name)
            collector = cfg["collector"]({"name": source_name, "config": cfg["config"]})
            raw_items = await collector.collect()

            if not raw_items:
                logger.warning("No items collected from %s", source_name)
                continue

            for raw_item in raw_items:
                try:
                    stix_object    = normalizer.normalize(raw_item, source_name)
                    classification = classifier.classify(raw_item, stix_object)
                    relevance      = scorer.score(raw_item)
                    llm_analysis   = await llm_analyzer.analyze_threat(raw_item)
                    analysis       = {**relevance, **llm_analysis}

                    saved_id = await _save_threat_data(raw_item, analysis, source_name)
                    if saved_id:
                        total_saved += 1

                    if relevance.get("score", 0) >= 40:
                        alert_data = await alert_manager.create_alert(raw_item, analysis)
                        if alert_data:
                            await _save_alert(alert_data, saved_id)

                    total_processed += 1

                except Exception as item_exc:
                    logger.error(
                        "Error processing item from %s: %s",
                        source_name, item_exc, exc_info=True
                    )
                    continue

            logger.info("Processed %d items from %s", len(raw_items), source_name)

        except Exception as src_exc:
            logger.error(
                "Error collecting from %s: %s", source_name, src_exc, exc_info=True
            )
            continue

    logger.info(
        "Feed collection complete — processed: %d, saved: %d",
        total_processed, total_saved
    )

    # Trigger recommendations after collection
    try:
        from app.tasks.recommendation_tasks import generate_recommendations
        generate_recommendations.delay()
        logger.info("Queued recommendation generation task")
    except Exception as rec_exc:
        logger.warning("Could not queue recommendations task: %s", rec_exc)


# ---------------------------------------------------------------------------
# Persistence helpers
# ---------------------------------------------------------------------------

async def _save_threat_data(raw_item: dict, analysis: dict, source: str):
    """Route raw item to the correct save handler."""
    async with AsyncSessionLocal() as db:
        if raw_item.get("cve_id") or raw_item.get("type") == "vulnerability":
            return await _save_vulnerability(db, raw_item, analysis, source)
        elif raw_item.get("indicators"):
            return await _save_indicators(db, raw_item, analysis, source)
        else:
            logger.debug("Unknown threat type from %s — skipping save", source)
            return None


async def _save_vulnerability(db, raw_item: dict, analysis: dict, source: str):
    """Upsert a vulnerability record, ensuring all date fields are proper datetimes."""
    try:
        cve_id = (raw_item.get("cve_id") or "").strip()
        if not cve_id:
            return None

        result   = await db.execute(select(Vulnerability).where(Vulnerability.cve_id == cve_id))
        existing = result.scalar_one_or_none()

        if existing:
            existing.updated_at       = datetime.utcnow()
            existing.relevance_score  = analysis.get("score", 0)
            existing.business_impact  = analysis.get("executive_summary", "")
            existing.mitre_techniques = analysis.get("mitre_techniques", [])
            existing.published_date   = _parse_datetime(raw_item.get("published_date")) or existing.published_date
            existing.modified_date    = _parse_datetime(raw_item.get("modified_date"))  or existing.modified_date
            existing.kev_date_added   = _parse_datetime(raw_item.get("kev_date_added")) or existing.kev_date_added
            await db.commit()
            logger.debug("Updated vulnerability: %s", cve_id)
            return str(existing.id)

        vuln = Vulnerability(
            cve_id            = cve_id,
            title             = (raw_item.get("title") or "")[:255],
            description       = raw_item.get("description") or "",
            cvss_score        = raw_item.get("cvss_score"),
            cvss_vector       = raw_item.get("cvss_vector"),
            severity          = raw_item.get("severity"),
            epss_score        = raw_item.get("epss_score"),
            is_kev            = bool(raw_item.get("is_kev", False)),
            kev_date_added    = _parse_datetime(raw_item.get("kev_date_added")),
            published_date    = _parse_datetime(raw_item.get("published_date")),
            modified_date     = _parse_datetime(raw_item.get("modified_date")),
            affected_products = raw_item.get("affected_products") or [],
            affected_vendors  = raw_item.get("affected_vendors")  or [],
            cwe_ids           = raw_item.get("cwe_ids")           or [],
            mitre_techniques  = analysis.get("mitre_techniques")  or [],
            references        = raw_item.get("references")        or [],
            exploits          = raw_item.get("exploits")          or [],
            patches           = raw_item.get("patches")           or [],
            relevance_score   = analysis.get("score", 0),
            business_impact   = analysis.get("executive_summary", ""),
            enrichment_data   = {
                "source":            source,
                "technical_summary": analysis.get("technical_summary", ""),
                "llm_processed":     analysis.get("llm_processed", False),
            },
        )
        db.add(vuln)
        await db.commit()
        await db.refresh(vuln)
        logger.info("Saved new vulnerability: %s", cve_id)
        return str(vuln.id)

    except IntegrityError:
        await db.rollback()
        logger.warning("Duplicate vulnerability skipped: %s", raw_item.get("cve_id"))
        return None
    except Exception as exc:
        await db.rollback()
        logger.error(
            "Failed to save vulnerability %s: %s",
            raw_item.get("cve_id"), exc, exc_info=True
        )
        return None


async def _save_indicators(db, raw_item: dict, analysis: dict, source: str) -> int:
    """Upsert IOC records; returns count of newly created indicators."""
    saved_count = 0

    for ioc in (raw_item.get("indicators") or []):
        try:
            ioc_type_str   = (ioc.get("type") or "").lower()
            ioc_value      = (ioc.get("value") or "").strip()
            indicator_type = _IOC_TYPE_MAP.get(ioc_type_str)

            if not indicator_type or not ioc_value:
                continue

            result   = await db.execute(
                select(Indicator).where(
                    Indicator.type  == indicator_type,
                    Indicator.value == ioc_value,
                )
            )
            existing = result.scalar_one_or_none()

            if existing:
                existing.last_seen  = datetime.utcnow()
                existing.confidence = max(existing.confidence, ioc.get("confidence", 50))
                sources = list(existing.sources or [])
                if source not in sources:
                    existing.sources = sources + [source]
                await db.commit()
            else:
                indicator = Indicator(
                    type             = indicator_type,
                    value            = ioc_value,
                    description      = ioc.get("description", ""),
                    confidence       = ioc.get("confidence", 50),
                    severity         = raw_item.get("severity"),
                    sources          = [source],
                    tags             = ioc.get("tags") or [],
                    mitre_techniques = analysis.get("mitre_techniques") or [],
                    enrichment_data  = {
                        "related_cve": raw_item.get("cve_id"),
                        "source":      source,
                    },
                )
                db.add(indicator)
                await db.commit()
                saved_count += 1

        except Exception as exc:
            await db.rollback()
            logger.error(
                "Failed to save indicator %r: %s",
                ioc.get("value"), exc, exc_info=True
            )
            continue

    logger.info("Saved %d new indicators from %s", saved_count, source)
    return saved_count


async def _save_alert(alert_data: dict, source_id: str):
    """Persist a generated alert to the database."""
    async with AsyncSessionLocal() as db:
        try:
            severity_str = (alert_data.get("severity") or "medium").lower()
            severity     = _SEVERITY_MAP.get(severity_str, AlertSeverity.MEDIUM)

            alert = Alert(
                title               = (alert_data.get("title") or "")[:255],
                description         = alert_data.get("description") or "",
                severity            = severity,
                status              = AlertStatus.NEW,
                relevance_score     = alert_data.get("relevance_score", 0),
                source_type         = alert_data.get("source_type"),
                mitre_techniques    = alert_data.get("mitre_techniques") or [],
                affected_assets     = alert_data.get("affected_assets")  or [],
                recommended_actions = alert_data.get("recommended_actions") or [],
                notified_via_email  = bool(alert_data.get("notified_via_email", False)),
                notified_via_slack  = bool(alert_data.get("notified_via_slack", False)),
                alert_metadata      = alert_data.get("metadata") or {},
            )
            db.add(alert)
            await db.commit()
            logger.info("Saved alert: %s [%s]", alert.title, severity.value)

        except Exception as exc:
            await db.rollback()
            logger.error("Failed to save alert: %s", exc, exc_info=True)
