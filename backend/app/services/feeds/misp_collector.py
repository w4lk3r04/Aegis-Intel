"""
MISP (Malware Information Sharing Platform) collector
"""
from typing import List, Dict, Any
from datetime import datetime, timedelta
import logging

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class MISPCollector(BaseFeedCollector):
    """Collect events from MISP instance"""
    
    async def collect(self) -> List[Dict[str, Any]]:
        """Collect recent events from MISP"""
        all_items = []
        
        if not self.url:
            self.log_collection(0, False, "MISP URL not configured")
            return []
        
        try:
            # Get events from last 7 days
            days_ago = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d")
            
            search_url = f"{self.url}/events/restSearch"
            
            # MISP requires specific headers
            headers = self.headers.copy()
            headers["Authorization"] = self.api_key  # MISP uses different auth
            headers["Accept"] = "application/json"
            headers["Content-Type"] = "application/json"
            
            # Search payload
            payload = {
                "returnFormat": "json",
                "published": True,
                "timestamp": days_ago,
                "limit": 100
            }
            
            import httpx
            async with httpx.AsyncClient(verify=False) as client:
                response = await client.post(
                    search_url,
                    headers=headers,
                    json=payload,
                    timeout=60
                )
                response.raise_for_status()
                data = response.json()
            
            if not data or "response" not in data:
                self.log_collection(0, False, "No data received")
                return []
            
            for event_wrapper in data.get("response", []):
                try:
                    event = event_wrapper.get("Event", {})
                    item = self._parse_event(event)
                    if item:
                        all_items.append(item)
                except Exception as e:
                    logger.error(f"Error parsing MISP event: {e}")
                    continue
            
            self.log_collection(len(all_items))
            return all_items
            
        except Exception as e:
            self.log_collection(0, False, str(e))
            return []
    
    def _parse_event(self, event: Dict) -> Dict[str, Any]:
        """Parse MISP event into standard format"""
        # Extract attributes (indicators)
        indicators = []
        for attr in event.get("Attribute", []):
            indicators.append({
                "type": attr.get("type"),
                "value": attr.get("value"),
                "category": attr.get("category"),
                "comment": attr.get("comment", "")
            })
        
        # Extract tags
        tags = []
        for tag in event.get("Tag", []):
            tags.append(tag.get("name"))
        
        return {
            "source": "MISP",
            "source_id": event.get("uuid"),
            "event_id": event.get("id"),
            "title": event.get("info"),
            "description": event.get("info"),
            "threat_level": event.get("threat_level_id"),
            "analysis": event.get("analysis"),
            "published": event.get("published"),
            "date": event.get("date"),
            "indicators": indicators,
            "tags": tags,
            "org_name": event.get("Orgc", {}).get("name", ""),
            "raw": event
        }
