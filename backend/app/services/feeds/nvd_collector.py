"""
NVD (National Vulnerability Database) collector
"""
from typing import List, Dict, Any
from datetime import datetime, timedelta
import logging

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class NVDCollector(BaseFeedCollector):
    """Collect CVEs from NVD"""
    
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    async def collect(self) -> List[Dict[str, Any]]:
        """Collect recent CVEs from NVD"""
        all_items = []
        
        try:
            # Get CVEs from last 7 days
            end_date = datetime.utcnow()
            start_date = end_date - timedelta(days=7)
            
            url = f"{self.BASE_URL}?pubStartDate={start_date.isoformat()}Z&pubEndDate={end_date.isoformat()}Z"
            
            data = await self.fetch_json(url, timeout=60)
            
            if not data or "vulnerabilities" not in data:
                self.log_collection(0, False, "No data received")
                return []
            
            for vuln_item in data.get("vulnerabilities", []):
                try:
                    cve = vuln_item.get("cve", {})
                    item = self._parse_cve(cve)
                    if item:
                        all_items.append(item)
                except Exception as e:
                    logger.error(f"Error parsing CVE: {e}")
                    continue
            
            self.log_collection(len(all_items))
            return all_items
            
        except Exception as e:
            self.log_collection(0, False, str(e))
            return []
    
    def _parse_cve(self, cve: Dict) -> Dict[str, Any]:
        """Parse NVD CVE into standard format"""
        cve_id = cve.get("id", "")
        
        # Get description
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        
        # Get CVSS scores
        metrics = cve.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", [{}])[0] if "cvssMetricV31" in metrics else {}
        cvss_data = cvss_v3.get("cvssData", {})
        
        # Get affected products
        affected_products = []
        configurations = cve.get("configurations", [])
        for config in configurations:
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    criteria = cpe_match.get("criteria", "")
                    if criteria:
                        affected_products.append(criteria)
        
        # Get references
        references = []
        for ref in cve.get("references", []):
            references.append({
                "url": ref.get("url"),
                "source": ref.get("source")
            })
        
        # Get CWE IDs
        cwe_ids = []
        weaknesses = cve.get("weaknesses", [])
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                cwe_ids.append(desc.get("value"))
        
        return {
            "source": "NVD",
            "source_id": cve_id,
            "cve_id": cve_id,
            "title": cve_id,
            "description": description,
            "cvss_score": cvss_data.get("baseScore"),
            "cvss_vector": cvss_data.get("vectorString"),
            "cvss_version": "3.1",
            "severity": cvss_data.get("baseSeverity", "").upper(),
            "published_date": cve.get("published"),
            "modified_date": cve.get("lastModified"),
            "affected_products": affected_products,
            "cwe_ids": cwe_ids,
            "references": references,
            "raw": cve
        }
