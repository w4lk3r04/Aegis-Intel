"""
Defacement feed collector — monitors Zone-H archive for defacement records.
Rate-limited to avoid overload.
"""
from typing import List, Dict, Any, Optional
import logging
import httpx
import re
from datetime import datetime, timedelta

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class DefacementCollector(BaseFeedCollector):
    """Collect website defacement records from Zone-H archive."""

    ZONEH_ARCHIVE_URL = "https://www.zone-h.org/archive"
    ZONEH_RECENT_URL = "https://www.zone-h.org/rss/defacements"

    def __init__(self, feed_source: Dict[str, Any]):
        super().__init__(feed_source)
        self.headers = {
            "User-Agent": "Mozilla/5.0 (compatible; AegisIntel/1.0; CTI Platform)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }

    async def collect(self) -> List[Dict[str, Any]]:
        items = []

        try:
            html = await self.fetch_text(self.ZONEH_RECENT_URL)
            if html:
                import xml.etree.ElementTree as ET
                root = ET.fromstring(html)
                ns = {"": "http://www.w3.org/2005/Atom"}

                for entry in root.findall(".//{http://www.w3.org/2005/Atom}entry"):
                    title = entry.findtext("{http://www.w3.org/2005/Atom}title", "")
                    link_el = entry.find("{http://www.w3.org/2005/Atom}link")
                    link = link_el.get("href", "") if link_el is not None else ""
                    published = entry.findtext("{http://www.w3.org/2005/Atom}published", "")
                    content = entry.findtext("{http://www.w3.org/2005/Atom}content", "")

                    # Parse attacker handle and target from title
                    handle_match = re.search(r"(?:defacement by|hacked by)\s+(\S+)", title, re.I)
                    attacker = handle_match.group(1) if handle_match else "unknown"

                    country_match = re.search(r"\[([A-Z]{2})\]", title)
                    country = country_match.group(1) if country_match else None

                    items.append({
                        "url": link,
                        "attacker_handle": attacker,
                        "country_code": country,
                        "timestamp": published,
                        "description": content[:300] if content else title,
                        "is_seizure": False,
                        "source": "zone-h",
                        "tags": ["defacement"],
                    })

                logger.info(f"[DefacementCollector] Collected {len(items)} defacement records")

        except Exception as e:
            logger.error(f"[DefacementCollector] Collection error: {e}")

        return items
