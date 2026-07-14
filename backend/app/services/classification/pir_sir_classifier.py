"""
PIR/SIR (Priority Intelligence Requirements / Specific Intelligence Requirements) classifier
"""
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)


class PIRSIRClassifier:
    """Classify threat intelligence into PIR and SIR categories"""
    
    # PIR Categories
    PIR_DEFINITIONS = {
        "PIR-01": "Strategic Threat Landscape - Nation-state actors, APTs, major campaigns",
        "PIR-02": "Tactical Threats - Immediate vulnerabilities, exploits, active attacks",
        "PIR-03": "Industry-Specific Threats - Sector-targeted campaigns and TTPs",
        "PIR-04": "Emerging Threats - Zero-days, new malware families, novel attack techniques"
    }
    
    # SIR Categories
    SIR_DEFINITIONS = {
        "SIR-01": "Vulnerability Intelligence - CVEs, patches, security advisories",
        "SIR-02": "Malware & Ransomware - Malware families, ransomware campaigns",
        "SIR-03": "Indicators of Compromise - IOCs, IP addresses, domains, hashes",
        "SIR-04": "Threat Actor Intelligence - APT groups, affiliations, TTPs",
        "SIR-05": "Regulatory & Compliance - Security standards, data breach notifications",
        "SIR-06": "Dark Web Intelligence - Data leaks, credentials, exploit sales"
    }
    
    def classify(self, threat_data: Dict[str, Any], stix_object: Dict) -> Dict[str, str]:
        """
        Classify threat intelligence into PIR and SIR categories
        Returns: dict with pir_class and sir_class
        """
        pir_class = self._classify_pir(threat_data, stix_object)
        sir_class = self._classify_sir(threat_data, stix_object)
        
        return {
            "pir_classification": pir_class,
            "sir_classification": sir_class,
            "pir_description": self.PIR_DEFINITIONS.get(pir_class, ""),
            "sir_description": self.SIR_DEFINITIONS.get(sir_class, "")
        }
    
    def _classify_pir(self, data: Dict, stix: Dict) -> str:
        """Classify into PIR category"""
        
        # PIR-04: Emerging Threats
        if self._is_emerging_threat(data, stix):
            return "PIR-04"
        
        # PIR-01: Strategic Threats
        if self._is_strategic_threat(data, stix):
            return "PIR-01"
        
        # PIR-02: Tactical Threats
        if self._is_tactical_threat(data, stix):
            return "PIR-02"
        
        # PIR-03: Industry-Specific
        if self._is_industry_specific(data, stix):
            return "PIR-03"
        
        # Default to tactical
        return "PIR-02"
    
    def _classify_sir(self, data: Dict, stix: Dict) -> str:
        """Classify into SIR category"""
        
        # SIR-01: Vulnerabilities
        if stix.get("type") == "vulnerability" or data.get("cve_id"):
            return "SIR-01"
        
        # SIR-02: Malware & Ransomware
        if stix.get("type") == "malware" or "ransomware" in str(data).lower():
            return "SIR-02"
        
        # SIR-03: IOCs
        if stix.get("type") == "indicator" or data.get("indicators"):
            return "SIR-03"
        
        # SIR-04: Threat Actors
        if stix.get("type") == "threat-actor" or data.get("adversary"):
            return "SIR-04"
        
        # SIR-05: Regulatory
        if self._is_regulatory(data):
            return "SIR-05"
        
        # SIR-06: Dark Web
        if self._is_dark_web(data):
            return "SIR-06"
        
        # Default to IOC
        return "SIR-03"
    
    def _is_emerging_threat(self, data: Dict, stix: Dict) -> bool:
        """Check if this is an emerging threat"""
        # Zero-day indicators
        if "zero-day" in str(data).lower() or "0-day" in str(data).lower():
            return True
        
        # Very recent CVEs with no patch
        if data.get("cve_id") and not data.get("patches"):
            return True
        
        # New malware families
        tags = data.get("tags", [])
        if any("new" in str(tag).lower() for tag in tags):
            return True
        
        return False
    
    def _is_strategic_threat(self, data: Dict, stix: Dict) -> bool:
        """Check if this is a strategic threat"""
        # Nation-state or APT indicators
        keywords = ["apt", "nation-state", "state-sponsored", "advanced persistent"]
        text = str(data).lower() + str(stix).lower()
        
        if any(kw in text for kw in keywords):
            return True
        
        # Major campaigns
        if stix.get("type") == "campaign":
            return True
        
        return False
    
    def _is_tactical_threat(self, data: Dict, stix: Dict) -> bool:
        """Check if this is a tactical threat"""
        # Active exploitation
        if data.get("is_kev") or data.get("exploits"):
            return True
        
        # High severity vulnerabilities
        cvss = data.get("cvss_score", 0)
        if cvss >= 7.0:
            return True
        
        # Active attacks
        if "active" in str(data).lower():
            return True
        
        return False
    
    def _is_industry_specific(self, data: Dict, stix: Dict) -> bool:
        """Check if this targets specific industries"""
        industries = data.get("industries", [])
        targeted_industries = data.get("target_industries", [])
        
        return len(industries) > 0 or len(targeted_industries) > 0
    
    def _is_regulatory(self, data: Dict) -> bool:
        """Check if this is regulatory intelligence"""
        keywords = ["compliance", "regulation", "gdpr", "breach notification", "regulatory"]
        text = str(data).lower()
        
        return any(kw in text for kw in keywords)
    
    def _is_dark_web(self, data: Dict) -> bool:
        """Check if this is dark web intelligence"""
        source = data.get("source", "").lower()
        
        # Check source
        if any(darkweb in source for darkweb in ["ransomware.live", "flare", "breach", "leak"]):
            return True
        
        # Check for breach/leak indicators
        keywords = ["data leak", "credential", "database dump", "breach", "dark web"]
        text = str(data).lower()
        
        return any(kw in text for kw in keywords)
