"""
Defacement Analyzer — links defacement attacker handles to known threat actor groups
and tracks defacement campaigns over time.
"""
from typing import List, Dict, Any, Optional
import logging
import re
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

# Known handle-to-actor mappings (curated)
KNOWN_HANDLES: Dict[str, str] = {
    # Nigerian cybercriminal handles
    "silentroot": "SilentCards",
    "ghostdriver": "GOLD SOUTHFIELD",
    "kigalidefacer": None,
    # APT-associated handles
    "h4x0r1337": "Muddled Libra",
    "cyberghost": None,
    "phisherman": None,
}


class DefacementAnalyzer:
    """Analyze defacement records for attribution and campaign tracking."""

    async def analyze(self, defacements: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze a batch of defacement records."""
        handle_counts: Dict[str, int] = {}
        country_counts: Dict[str, int] = {}
        industry_counts: Dict[str, int] = {}
        attributed = 0

        for d in defacements:
            handle = d.get("attacker_handle", "").lower()
            if handle:
                handle_counts[handle] = handle_counts.get(handle, 0) + 1

            country = d.get("country_code")
            if country:
                country_counts[country] = country_counts.get(country, 0) + 1

            industry = d.get("target_industry")
            if industry:
                industry_counts[industry] = industry_counts.get(industry, 0) + 1

            # Try attribution
            if handle:
                actor = self.attrib_handle(handle)
                if actor:
                    attributed += 1

        return {
            "total_defacements": len(defacements),
            "attributed_count": attributed,
            "unique_handles": len(handle_counts),
            "top_handles": sorted(handle_counts.items(), key=lambda x: x[1], reverse=True)[:10],
            "countries": sorted(country_counts.items(), key=lambda x: x[1], reverse=True),
            "target_industries": sorted(industry_counts.items(), key=lambda x: x[1], reverse=True),
            "analyzed_at": datetime.utcnow().isoformat(),
        }

    def attrib_handle(self, handle: str) -> Optional[str]:
        """Attempt to attribute a defacement handle to a known threat actor."""
        return KNOWN_HANDLES.get(handle.lower())

    async def find_campaigns(self, defacements: List[Dict[str, Any]], window_hours: int = 72) -> List[Dict]:
        """Group defacements into time-based campaigns."""
        sorted_items = sorted(defacements, key=lambda d: d.get("timestamp", ""))
        campaigns = []

        active_campaign: List[Dict] = []
        for item in sorted_items:
            if not active_campaign:
                active_campaign.append(item)
                continue

            last_ts = active_campaign[-1].get("timestamp")
            curr_ts = item.get("timestamp")
            if last_ts and curr_ts:
                try:
                    delta = datetime.fromisoformat(curr_ts) - datetime.fromisoformat(last_ts)
                    if delta.total_seconds() / 3600 > window_hours:
                        campaigns.append(active_campaign)
                        active_campaign = [item]
                    else:
                        active_campaign.append(item)
                except Exception:
                    active_campaign.append(item)
            else:
                active_campaign.append(item)

        if active_campaign:
            campaigns.append(active_campaign)

        return [
            {
                "campaign_id": f"def-campaign-{i}",
                "start": c[0].get("timestamp"),
                "end": c[-1].get("timestamp"),
                "count": len(c),
                "attacker_handles": list(set(d.get("attacker_handle") for d in c if d.get("attacker_handle"))),
                "countries": list(set(d.get("country_code") for d in c if d.get("country_code"))),
            }
            for i, c in enumerate(campaigns)
        ]
