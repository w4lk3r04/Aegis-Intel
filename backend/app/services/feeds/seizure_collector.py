"""
Seizure / law enforcement takedown tracker.
Monitors FBI, DOJ, INTERPOL press releases for domain seizures and cybercrime operations.
"""
from typing import List, Dict, Any, Optional
import logging
import httpx
import re
from datetime import datetime, timedelta

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class SeizureCollector(BaseFeedCollector):
    """Monitor law enforcement press releases for cyber operation takedowns."""

    FBI_PRESS_RSS = "https://www.fbi.gov/feeds/feeds/cyber-news/rss.xml"
    DOJ_PRESS_RSS = "https://www.justice.gov/feeds/opa/justice-news.xml"
    INTERPOL_NEWS_RSS = "https://www.interpol.int/en/News-and-Events/News/feed.rss"

    SEIZURE_KEYWORDS = [
        "seizure", "takedown", "shut down", "dismantled", "operation",
        "domain", "seized", "cybercrime", "coordinated", "law enforcement",
    ]

    def __init__(self, feed_source: Dict[str, Any]):
        super().__init__(feed_source)
        self.headers = {
            "User-Agent": "AegisIntel/1.0 (CTI Platform; seizure monitoring)",
        }

    async def collect(self) -> List[Dict[str, Any]]:
        items = []

        await self._check_feed(self.FBI_PRESS_RSS, "FBI", items)
        await self._check_feed(self.DOJ_PRESS_RSS, "DOJ", items)
        await self._check_feed(self.INTERPOL_NEWS_RSS, "INTERPOL", items)

        return items

    async def _check_feed(self, url: str, source_name: str, items: List[Dict]):
        try:
            xml = await self.fetch_text(url)
            if not xml:
                return

            import xml.etree.ElementTree as ET
            root = ET.fromstring(xml)

            for item in root.findall(".//item"):
                title = item.findtext("title", "")
                link = item.findtext("link", "")
                description = item.findtext("description", "")
                pub_date = item.findtext("pubDate", "")

                text = (title + " " + description).lower()
                if any(kw in text for kw in self.SEIZURE_KEYWORDS):
                    # Extract operation name if present
                    op_match = re.search(r"Operation\s+(\w+)", title + " " + description, re.I)
                    operation = f"Operation {op_match.group(1)}" if op_match else None

                    items.append({
                        "title": title,
                        "url": link,
                        "description": description[:500],
                        "timestamp": pub_date,
                        "is_seizure": True,
                        "operation_name": operation,
                        "source": source_name,
                        "tags": ["seizure", "takedown"],
                    })

            logger.info(f"[SeizureCollector] Checked {source_name}: {len([i for i in items if i.get('source') == source_name])} seizure items")

        except Exception as e:
            logger.error(f"[SeizureCollector] RSS error for {source_name}: {e}")
