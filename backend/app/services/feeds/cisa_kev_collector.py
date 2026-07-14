"""
CISA Known Exploited Vulnerabilities (KEV) collector
"""
from typing import List, Dict, Any
import logging

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class CISAKEVCollector(BaseFeedCollector):
    """Collect KEV catalog from CISA"""
    
    KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
    
    async def collect(self) -> List[Dict[str, Any]]:
        """Collect CISA KEV catalog"""
        all_items = []
        
        try:
            data = await self._fetch_kev_data()
            
            if not data or "vulnerabilities" not in data:
                self.log_collection(0, False, "No data received from KEV source or mirror")
                return []
            
            for vuln in data.get("vulnerabilities", []):
                try:
                    item = self._parse_kev(vuln)
                    if item:
                        all_items.append(item)
                except Exception as e:
                    logger.error(f"Error parsing KEV: {e}")
                    continue
            
            self.log_collection(len(all_items))
            return all_items
            
        except Exception as e:
            self.log_collection(0, False, str(e))
            return []

    async def _fetch_kev_data(self) -> Dict[str, Any]:
        """Fetch KEV data from CISA first, then fall back to the official GitHub mirror."""
        for url in (self.KEV_URL, self.KEV_MIRROR_URL):
            data = await self.fetch_json(url, timeout=60)
            if data and "vulnerabilities" in data:
                if url != self.KEV_URL:
                    logger.warning(f"Using KEV mirror because primary source was unavailable: {url}")
                return data

        return {}
    
    def _parse_kev(self, vuln: Dict) -> Dict[str, Any]:
        """Parse CISA KEV into standard format"""
        return {
            "source": "CISA KEV",
            "source_id": vuln.get("cveID"),
            "cve_id": vuln.get("cveID"),
            "title": vuln.get("vulnerabilityName"),
            "description": vuln.get("shortDescription"),
            "is_kev": True,
            "kev_date_added": vuln.get("dateAdded"),
            "kev_due_date": vuln.get("dueDate"),
            "vendor_project": vuln.get("vendorProject"),
            "product": vuln.get("product"),
            "required_action": vuln.get("requiredAction"),
            "known_ransomware_use": vuln.get("knownRansomwareCampaignUse", "Unknown"),
            "notes": vuln.get("notes", ""),
            "raw": vuln
        }
