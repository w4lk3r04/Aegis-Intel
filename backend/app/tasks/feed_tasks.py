"""
Celery tasks for feed collection
"""
from celery import shared_task
import logging
import asyncio
from datetime import datetime, timezone
from sqlalchemy.exc import IntegrityError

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


def _parse_datetime(value):
    """Convert common feed timestamp formats into naive UTC datetimes."""
    if not value or isinstance(value, datetime):
        return value

    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            try:
                parsed = datetime.strptime(value, "%Y-%m-%d")
            except ValueError:
                logger.warning(f"Unable to parse datetime value: {value}")
                return None

        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)

        return parsed

    return value


@shared_task(name="app.tasks.feed_tasks.collect_all_feeds")
def collect_all_feeds():
    """Collect from all configured feeds"""
    logger.info("Starting feed collection job")
    
    # Run async collection
    asyncio.run(_async_collect_all_feeds())
    
    logger.info("Feed collection job completed")
    return {"status": "completed"}


async def _async_collect_all_feeds():
    """Async feed collection"""
    collectors = [
        {"name": "CISA KEV", "collector": CISAKEVCollector, "config": {}},
        {"name": "NVD", "collector": NVDCollector, "config": {}},
        {"name": "Ransomware.live", "collector": RansomwareLiveCollector, "config": {}},
        {"name": "GitHub Advisories", "collector": GitHubAdvisoriesCollector, "config": {}},
    ]
    
    # Initialize services
    normalizer = STIXNormalizer()
    classifier = PIRSIRClassifier()
    scorer = RelevanceScorer()
    llm_analyzer = LLMAnalyzer()
    alert_manager = AlertManager()
    
    total_processed = 0
    total_saved = 0
    
    for collector_config in collectors:
        try:
            logger.info(f"Collecting from {collector_config['name']}")
            
            # Initialize collector
            feed_source = {
                "name": collector_config["name"],
                "config": collector_config["config"]
            }
            collector = collector_config["collector"](feed_source)
            
            # Collect raw data
            raw_items = await collector.collect()
            
            if not raw_items:
                logger.warning(f"No items collected from {collector_config['name']}")
                continue
            
            # Process each item
            for raw_item in raw_items:
                try:
                    # Normalize to STIX
                    stix_object = normalizer.normalize(raw_item, collector_config["name"])
                    
                    # Classify
                    classification = classifier.classify(raw_item, stix_object)
                    
                    # Score relevance
                    relevance = scorer.score(raw_item)
                    
                    # LLM analysis
                    llm_analysis = await llm_analyzer.analyze_threat(raw_item)
                    
                    # Merge analysis
                    analysis = {**relevance, **llm_analysis}
                    
                    # Save to database
                    saved = await _save_threat_data(
                        raw_item, 
                        analysis, 
                        collector_config["name"]
                    )
                    
                    if saved:
                        total_saved += 1
                    
                    # Create alert if relevant
                    if relevance["score"] >= 40:
                        alert = await alert_manager.create_alert(raw_item, analysis)
                        if alert:
                            await _save_alert(alert, saved)
                    
                    total_processed += 1
                    
                except Exception as e:
                    logger.error(f"Error processing item: {e}")
                    continue
            
            logger.info(f"Processed {len(raw_items)} items from {collector_config['name']}")
            
        except Exception as e:
            logger.error(f"Error collecting from {collector_config['name']}: {e}")
            continue
    
    logger.info(f"Total items processed: {total_processed}, saved: {total_saved}")

    # Trigger recommendation generation after feed collection completes
    try:
        from app.tasks.recommendation_tasks import generate_recommendations
        generate_recommendations.delay()
        logger.info("Queued recommendation generation task")
    except Exception as e:
        logger.warning(f"Could not queue recommendations task: {e}")


async def _save_threat_data(raw_item: dict, analysis: dict, source: str) -> str:
    """Save threat data to database"""
    async with AsyncSessionLocal() as db:
        # Determine if it's a vulnerability or indicator
        if raw_item.get("cve_id") or raw_item.get("type") == "vulnerability":
            return await _save_vulnerability(db, raw_item, analysis, source)
        elif raw_item.get("indicators"):
            return await _save_indicators(db, raw_item, analysis, source)
        else:
            logger.warning(f"Unknown threat type, skipping save")
            return None


async def _save_vulnerability(db, raw_item: dict, analysis: dict, source: str) -> str:
    """Save vulnerability to database"""
    from sqlalchemy import select
    try:
        cve_id = raw_item.get("cve_id", "")
        if not cve_id:
            return None

        # Check if vulnerability exists
        result = await db.execute(select(Vulnerability).where(Vulnerability.cve_id == cve_id))
        existing = result.scalar_one_or_none()

        if existing:
            existing.updated_at = datetime.utcnow()
            existing.relevance_score = analysis.get("score", 0)
            existing.business_impact = analysis.get("executive_summary", "")
            existing.mitre_techniques = analysis.get("mitre_techniques", [])
            await db.commit()
            logger.debug(f"Updated vulnerability: {cve_id}")
            return str(existing.id)
        else:
            vuln = Vulnerability(
                cve_id=cve_id,
                title=raw_item.get("title", "")[:255],
                description=raw_item.get("description", ""),
                cvss_score=raw_item.get("cvss_score"),
                cvss_vector=raw_item.get("cvss_vector"),
                severity=raw_item.get("severity"),
                epss_score=raw_item.get("epss_score"),
                is_kev=raw_item.get("is_kev", False),
                affected_products=raw_item.get("affected_products", []),
                affected_vendors=raw_item.get("affected_vendors", []),
                cwe_ids=raw_item.get("cwe_ids", []),
                mitre_techniques=analysis.get("mitre_techniques", []),
                references=raw_item.get("references", []),
                exploits=raw_item.get("exploits", []),
                patches=raw_item.get("patches", []),
                relevance_score=analysis.get("score", 0),
                business_impact=analysis.get("executive_summary", ""),
                published_date=_parse_datetime(raw_item.get("published_date")),
                modified_date=_parse_datetime(raw_item.get("modified_date")),
                kev_date_added=_parse_datetime(raw_item.get("kev_date_added")),
                enrichment_data={
                    "source": source,
                    "technical_summary": analysis.get("technical_summary", ""),
                    "llm_processed": analysis.get("llm_processed", False)
                }
            )
            db.add(vuln)
            await db.commit()
            await db.refresh(vuln)
            logger.info(f"Saved new vulnerability: {cve_id}")
            return str(vuln.id)

    except IntegrityError:
        await db.rollback()
        logger.warning(f"Duplicate vulnerability {raw_item.get('cve_id')}")
        return None
    except Exception as e:
        await db.rollback()
        logger.error(f"Failed to save vulnerability: {e}")
        return None


async def _save_indicators(db, raw_item: dict, analysis: dict, source: str) -> int:
    """Save indicators to database"""
    from sqlalchemy import select
    try:
        indicators = raw_item.get("indicators", [])
        saved_count = 0

        type_mapping = {
            "ipv4": IndicatorType.IPV4,
            "ipv6": IndicatorType.IPV6,
            "domain": IndicatorType.DOMAIN,
            "url": IndicatorType.URL,
            "email": IndicatorType.EMAIL,
            "md5": IndicatorType.FILE_HASH_MD5,
            "sha1": IndicatorType.FILE_HASH_SHA1,
            "sha256": IndicatorType.FILE_HASH_SHA256,
        }

        for ioc in indicators:
            try:
                ioc_type = ioc.get("type", "").lower()
                ioc_value = ioc.get("value", "")
                indicator_type = type_mapping.get(ioc_type)

                if not indicator_type or not ioc_value:
                    continue

                result = await db.execute(
                    select(Indicator).where(
                        Indicator.type == indicator_type,
                        Indicator.value == ioc_value
                    )
                )
                existing = result.scalar_one_or_none()

                if existing:
                    existing.last_seen = datetime.utcnow()
                    existing.confidence = max(existing.confidence, ioc.get("confidence", 50))
                    sources = existing.sources or []
                    if source not in sources:
                        existing.sources = sources + [source]
                    await db.commit()
                else:
                    indicator = Indicator(
                        type=indicator_type,
                        value=ioc_value,
                        description=ioc.get("description", ""),
                        confidence=ioc.get("confidence", 50),
                        severity=raw_item.get("severity"),
                        sources=[source],
                        tags=ioc.get("tags", []),
                        mitre_techniques=analysis.get("mitre_techniques", []),
                        enrichment_data={
                            "related_cve": raw_item.get("cve_id"),
                            "source": source
                        }
                    )
                    db.add(indicator)
                    await db.commit()
                    saved_count += 1

            except Exception as e:
                await db.rollback()
                logger.error(f"Failed to save indicator: {e}")
                continue

        logger.info(f"Saved {saved_count} new indicators")
        return saved_count

    except Exception as e:
        logger.error(f"Failed to save indicators: {e}")
        return 0


async def _save_alert(alert_data: dict, source_id: str):
    """Save alert to database"""
    async with AsyncSessionLocal() as db:
        try:
            severity_map = {
                "critical": AlertSeverity.CRITICAL,
                "high": AlertSeverity.HIGH,
                "medium": AlertSeverity.MEDIUM,
                "low": AlertSeverity.LOW
            }

            alert = Alert(
                title=alert_data.get("title", "")[:255],
                description=alert_data.get("description", ""),
                severity=severity_map.get(alert_data.get("severity", "medium"), AlertSeverity.MEDIUM),
                status=AlertStatus.NEW,
                relevance_score=alert_data.get("relevance_score", 0),
                source_type=alert_data.get("source_type"),
                mitre_techniques=alert_data.get("mitre_techniques", []),
                affected_assets=alert_data.get("affected_assets", []),
                recommended_actions=alert_data.get("recommended_actions", []),
                notified_via_email=alert_data.get("notified_via_email", False),
                notified_via_slack=alert_data.get("notified_via_slack", False),
                alert_metadata=alert_data.get("metadata", {})
            )

            db.add(alert)
            await db.commit()
            logger.info(f"Saved alert: {alert.title}")

        except Exception as e:
            await db.rollback()
            logger.error(f"Failed to save alert: {e}")


@shared_task(name="app.tasks.feed_tasks.collect_single_feed")
def collect_single_feed(feed_source_id: str):
    """Collect from a single feed source"""
    logger.info(f"Collecting from feed: {feed_source_id}")
    
    # TODO: Implement single feed collection
    
    return {"status": "completed", "feed_id": feed_source_id}
