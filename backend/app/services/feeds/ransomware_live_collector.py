"""
Ransomware.live feed collector
"""
from typing import List, Dict, Any
import logging

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class RansomwareLiveCollector(BaseFeedCollector):
    """Collect ransomware victim data from ransomware.live"""
    
    BASE_URL = "https://api.ransomware.live"
    
    async def collect(self) -> List[Dict[str, Any]]:
        """Collect recent ransomware victims"""
        all_items = []
        
        try:
            # Get recent victims
            url = f"{self.BASE_URL}/recentvictims"
            data = await self.fetch_json(url)
            
            if not data:
                self.log_collection(0, False, "No data received")
                return []
            
            for victim in data:
                try:
                    item = self._parse_victim(victim)
                    if item:
                        all_items.append(item)
                except Exception as e:
                    logger.error(f"Error parsing victim: {e}")
                    continue
            
            self.log_collection(len(all_items))
            return all_items
            
        except Exception as e:
            self.log_collection(0, False, str(e))
            return []
    
    def _parse_victim(self, victim: Dict) -> Dict[str, Any]:
        """Parse ransomware victim into standard format"""
        return {
            "source": "Ransomware.live",
            "source_id": victim.get("post_id", ""),
            "title": f"Ransomware Victim: {victim.get('victim', 'Unknown')}",
            "description": f"{victim.get('group_name', 'Unknown')} ransomware group claimed {victim.get('victim', 'unknown organization')}",
            "victim_name": victim.get("victim"),
            "ransomware_group": victim.get("group_name"),
            "discovered": victim.get("discovered"),
            "published": victim.get("published"),
            "country": victim.get("country", "Unknown"),
            "website": victim.get("website", ""),
            "post_url": victim.get("post_url", ""),
            "tags": ["ransomware", victim.get("group_name", "").lower()],
            "threat_type": "ransomware",
            "raw": victim
        }
