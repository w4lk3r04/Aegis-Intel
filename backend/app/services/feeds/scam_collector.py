"""
Scam / phishing feed collector — aggregates from open phishing intelligence sources.
Rate-limited to prevent IP bans.
"""
from typing import List, Dict, Any
import logging
import httpx
from datetime import datetime

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class ScamCollector(BaseFeedCollector):
    """Collect phishing and scam domain intelligence from open feeds."""

    PHISHTANK_API = "https://data.phishtank.com/data/online-valid.csv"
    URLHAUS_DOWNLOAD = "https://urlhaus.abuse.ch/downloads/text_recent/"
    OPENPHISH_FEED = "https://openphish.com/feed.txt"

    def __init__(self, feed_source: Dict[str, Any]):
        super().__init__(feed_source)
        self.api_key = feed_source.get("api_key")

    async def collect(self) -> List[Dict[str, Any]]:
        items = []

        await self._collect_from_openphish(items)
        await self._collect_from_urlhaus(items)

        return items

    async def _collect_from_openphish(self, items: List[Dict]):
        try:
            text = await self.fetch_text(self.OPENPHISH_FEED, timeout=30)
            if text:
                urls = [line.strip() for line in text.strip().split("\n") if line.strip()]
                for url in urls[:200]:
                    items.append({
                        "value": url,
                        "type": "url",
                        "source": "openphish",
                        "threat_type": "phishing",
                        "description": f"Phishing URL from OpenPhish feed",
                        "timestamp": datetime.utcnow().isoformat(),
                        "tags": ["phishing", "scam"],
                    })
                logger.info(f"[ScamCollector] Collected {len(urls[:200])} phishing URLs from OpenPhish")
        except Exception as e:
            logger.error(f"[ScamCollector] OpenPhish error: {e}")

    async def _collect_from_urlhaus(self, items: List[Dict]):
        try:
            text = await self.fetch_text(self.URLHAUS_DOWNLOAD, timeout=30)
            if text:
                lines = text.strip().split("\n")
                for line in lines[:200]:
                    line = line.strip()
                    if line and not line.startswith("#") and not line.startswith("http"):
                        parts = line.split()
                        if len(parts) >= 1:
                            items.append({
                                "value": parts[0],
                                "type": "url",
                                "source": "urlhaus",
                                "threat_type": "malware_url",
                                "description": "Malware distribution URL from URLhaus",
                                "timestamp": datetime.utcnow().isoformat(),
                                "tags": ["malware", "urlhaus"],
                            })
                logger.info(f"[ScamCollector] Collected {min(len(lines), 200)} URLs from URLhaus")
        except Exception as e:
            logger.error(f"[ScamCollector] URLhaus error: {e}")
