"""
AlienVault OTX feed collector
"""
from typing import List, Dict, Any
import logging

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class AlienVaultOTXCollector(BaseFeedCollector):
    """Collect threat intelligence from AlienVault OTX"""
    
    BASE_URL = "https://otx.alienvault.com/api/v1"
    
    async def collect(self) -> List[Dict[str, Any]]:
        """Collect pulses from AlienVault OTX"""
        all_items = []
        
        try:
            # Get subscribed pulses
            pulses_url = f"{self.BASE_URL}/pulses/subscribed"
            data = await self.fetch_json(pulses_url)
            
            if not data or "results" not in data:
                self.log_collection(0, False, "No data received")
                return []
            
            for pulse in data.get("results", []):
                try:
                    item = self._parse_pulse(pulse)
                    if item:
                        all_items.append(item)
                except Exception as e:
                    logger.error(f"Error parsing pulse: {e}")
                    continue
            
            self.log_collection(len(all_items))
            return all_items
            
        except Exception as e:
            self.log_collection(0, False, str(e))
            return []
    
    def _parse_pulse(self, pulse: Dict) -> Dict[str, Any]:
        """Parse OTX pulse into standard format"""
        indicators = []
        
        for indicator in pulse.get("indicators", []):
            indicators.append({
                "type": indicator.get("type"),
                "value": indicator.get("indicator"),
                "description": indicator.get("description", "")
            })
        
        return {
            "source": "AlienVault OTX",
            "source_id": pulse.get("id"),
            "title": pulse.get("name"),
            "description": pulse.get("description"),
            "created": pulse.get("created"),
            "modified": pulse.get("modified"),
            "tags": pulse.get("tags", []),
            "references": pulse.get("references", []),
            "adversary": pulse.get("adversary", ""),
            "targeted_countries": pulse.get("targeted_countries", []),
            "industries": pulse.get("industries", []),
            "indicators": indicators,
            "mitre_attack": pulse.get("attack_ids", []),
            "raw": pulse
        }
