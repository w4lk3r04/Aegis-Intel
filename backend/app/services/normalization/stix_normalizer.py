"""
STIX 2.1 normalization service
"""
from typing import Dict, Any
from datetime import datetime
import uuid
import logging

logger = logging.getLogger(__name__)


class STIXNormalizer:
    """Convert various feed formats to STIX 2.1"""
    
    def normalize(self, raw_data: Dict[str, Any], source: str) -> Dict[str, Any]:
        """
        Normalize raw feed data to STIX 2.1 format
        """
        try:
            # Determine STIX object type based on content
            if self._is_vulnerability(raw_data):
                return self._create_vulnerability(raw_data, source)
            elif self._is_malware(raw_data):
                return self._create_malware(raw_data, source)
            elif self._is_threat_actor(raw_data):
                return self._create_threat_actor(raw_data, source)
            elif self._is_campaign(raw_data):
                return self._create_campaign(raw_data, source)
            elif self._has_indicators(raw_data):
                return self._create_indicator_bundle(raw_data, source)
            else:
                return self._create_report(raw_data, source)
                
        except Exception as e:
            logger.error(f"STIX normalization failed: {e}")
            return self._create_report(raw_data, source)
    
    def _is_vulnerability(self, data: Dict) -> bool:
        """Check if data represents a vulnerability"""
        return ("cve_id" in data or "cvss_score" in data or 
                "ghsa_id" in data or data.get("source") in ["NVD", "CISA KEV", "GitHub Advisories"])
    
    def _is_malware(self, data: Dict) -> bool:
        """Check if data represents malware"""
        return ("ransomware_group" in data or "malware_family" in data or
                data.get("threat_type") == "ransomware")
    
    def _is_threat_actor(self, data: Dict) -> bool:
        """Check if data represents a threat actor"""
        return "adversary" in data and data["adversary"]
    
    def _is_campaign(self, data: Dict) -> bool:
        """Check if data represents a campaign"""
        return "campaign" in data or "campaign_id" in data
    
    def _has_indicators(self, data: Dict) -> bool:
        """Check if data contains IOCs"""
        return "indicators" in data and len(data["indicators"]) > 0
    
    def _create_vulnerability(self, data: Dict, source: str) -> Dict:
        """Create STIX vulnerability object"""
        vuln_id = data.get("cve_id") or data.get("ghsa_id") or str(uuid.uuid4())
        
        stix_obj = {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": f"vulnerability--{uuid.uuid4()}",
            "created": datetime.utcnow().isoformat() + "Z",
            "modified": datetime.utcnow().isoformat() + "Z",
            "name": vuln_id,
            "description": data.get("description", ""),
            "external_references": [
                {
                    "source_name": source,
                    "external_id": vuln_id
                }
            ]
        }
        
        # Add CVE reference if available
        if data.get("cve_id"):
            stix_obj["external_references"].append({
                "source_name": "cve",
                "external_id": data["cve_id"],
                "url": f"https://nvd.nist.gov/vuln/detail/{data['cve_id']}"
            })
        
        # Add custom properties (x_ prefix for non-standard fields)
        if data.get("cvss_score"):
            stix_obj["x_cvss_score"] = data["cvss_score"]
        if data.get("severity"):
            stix_obj["x_severity"] = data["severity"]
        if data.get("affected_products"):
            stix_obj["x_affected_products"] = data["affected_products"]
        
        return stix_obj
    
    def _create_malware(self, data: Dict, source: str) -> Dict:
        """Create STIX malware object"""
        name = data.get("ransomware_group") or data.get("malware_family") or "Unknown Malware"
        
        return {
            "type": "malware",
            "spec_version": "2.1",
            "id": f"malware--{uuid.uuid4()}",
            "created": datetime.utcnow().isoformat() + "Z",
            "modified": datetime.utcnow().isoformat() + "Z",
            "name": name,
            "description": data.get("description", ""),
            "is_family": True,
            "malware_types": ["ransomware"] if "ransomware" in data.get("threat_type", "") else ["unknown"],
            "x_source": source,
            "x_victim": data.get("victim_name", ""),
            "x_country": data.get("country", "")
        }
    
    def _create_threat_actor(self, data: Dict, source: str) -> Dict:
        """Create STIX threat actor object"""
        return {
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": f"threat-actor--{uuid.uuid4()}",
            "created": datetime.utcnow().isoformat() + "Z",
            "modified": datetime.utcnow().isoformat() + "Z",
            "name": data.get("adversary", "Unknown"),
            "description": data.get("description", ""),
            "threat_actor_types": ["unknown"],
            "aliases": data.get("aliases", []),
            "x_source": source,
            "x_targeted_countries": data.get("targeted_countries", []),
            "x_industries": data.get("industries", [])
        }
    
    def _create_campaign(self, data: Dict, source: str) -> Dict:
        """Create STIX campaign object"""
        return {
            "type": "campaign",
            "spec_version": "2.1",
            "id": f"campaign--{uuid.uuid4()}",
            "created": datetime.utcnow().isoformat() + "Z",
            "modified": datetime.utcnow().isoformat() + "Z",
            "name": data.get("campaign", "Unknown Campaign"),
            "description": data.get("description", ""),
            "x_source": source
        }
    
    def _create_indicator_bundle(self, data: Dict, source: str) -> Dict:
        """Create STIX indicator bundle"""
        indicators = []
        
        for ioc in data.get("indicators", []):
            indicator = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": datetime.utcnow().isoformat() + "Z",
                "modified": datetime.utcnow().isoformat() + "Z",
                "name": f"{ioc.get('type', 'unknown')}:{ioc.get('value', '')}",
                "pattern": self._create_pattern(ioc),
                "pattern_type": "stix",
                "valid_from": datetime.utcnow().isoformat() + "Z",
                "indicator_types": [ioc.get("type", "unknown")],
                "description": ioc.get("description", ""),
                "x_source": source
            }
            indicators.append(indicator)
        
        # Create bundle
        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": indicators
        }
    
    def _create_report(self, data: Dict, source: str) -> Dict:
        """Create STIX report object"""
        return {
            "type": "report",
            "spec_version": "2.1",
            "id": f"report--{uuid.uuid4()}",
            "created": datetime.utcnow().isoformat() + "Z",
            "modified": datetime.utcnow().isoformat() + "Z",
            "name": data.get("title", "Threat Intelligence Report"),
            "description": data.get("description", ""),
            "published": data.get("published_date", datetime.utcnow().isoformat() + "Z"),
            "report_types": ["threat-report"],
            "object_refs": [],
            "x_source": source,
            "x_tags": data.get("tags", []),
            "x_raw_data": data
        }
    
    def _create_pattern(self, ioc: Dict) -> str:
        """Create STIX pattern from IOC"""
        ioc_type = ioc.get("type", "").lower()
        value = ioc.get("value", "")
        
        # Map IOC types to STIX patterns
        type_mapping = {
            "ipv4": f"[ipv4-addr:value = '{value}']",
            "ipv6": f"[ipv6-addr:value = '{value}']",
            "domain": f"[domain-name:value = '{value}']",
            "url": f"[url:value = '{value}']",
            "email": f"[email-addr:value = '{value}']",
            "md5": f"[file:hashes.MD5 = '{value}']",
            "sha1": f"[file:hashes.SHA1 = '{value}']",
            "sha256": f"[file:hashes.'SHA-256' = '{value}']",
        }
        
        return type_mapping.get(ioc_type, f"[file:name = '{value}']")
