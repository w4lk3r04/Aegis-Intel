"""
MITRE ATT&CK enrichment service using official mitreattack-python library
"""
from typing import Dict, Any, List, Optional
import logging
from pathlib import Path
import json

logger = logging.getLogger(__name__)

# Initialize MITRE ATT&CK data (will download on first use)
_attack_data = None


def get_attack_data():
    """Get or initialize MITRE ATT&CK data"""
    global _attack_data
    
    if _attack_data is None:
        try:
            from mitreattack.stix20 import MitreAttackData
            
            # This will download enterprise-attack.json on first run
            _attack_data = MitreAttackData("enterprise-attack.json")
            logger.info("MITRE ATT&CK data loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load MITRE ATT&CK data: {e}")
            _attack_data = None
    
    return _attack_data


class MITREEnricher:
    """Enrich threat intelligence with MITRE ATT&CK data"""
    
    def __init__(self):
        self.attack_data = get_attack_data()
    
    def enrich_technique(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """
        Enrich a MITRE ATT&CK technique ID with full details
        
        Args:
            technique_id: Technique ID (e.g., "T1190", "T1059.001")
        
        Returns:
            Dictionary with technique details or None if not found
        """
        if not self.attack_data:
            logger.warning("MITRE ATT&CK data not available")
            return None
        
        try:
            # Get technique object
            techniques = self.attack_data.get_techniques(remove_revoked_deprecated=True)
            
            for technique in techniques:
                # Check if this is the technique we're looking for
                external_refs = technique.get("external_references", [])
                for ref in external_refs:
                    if ref.get("source_name") == "mitre-attack" and ref.get("external_id") == technique_id:
                        return self._parse_technique(technique)
            
            logger.warning(f"Technique {technique_id} not found in MITRE ATT&CK")
            return None
            
        except Exception as e:
            logger.error(f"Error enriching technique {technique_id}: {e}")
            return None
    
    def enrich_multiple_techniques(self, technique_ids: List[str]) -> List[Dict[str, Any]]:
        """
        Enrich multiple MITRE ATT&CK techniques
        
        Args:
            technique_ids: List of technique IDs
        
        Returns:
            List of technique details
        """
        enriched = []
        
        for tech_id in technique_ids:
            tech_data = self.enrich_technique(tech_id)
            if tech_data:
                enriched.append(tech_data)
        
        return enriched
    
    def get_technique_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """
        Search for technique by name
        
        Args:
            name: Technique name or partial name
        
        Returns:
            Dictionary with technique details or None
        """
        if not self.attack_data:
            return None
        
        try:
            techniques = self.attack_data.get_techniques(remove_revoked_deprecated=True)
            
            name_lower = name.lower()
            for technique in techniques:
                tech_name = technique.get("name", "").lower()
                if name_lower in tech_name:
                    return self._parse_technique(technique)
            
            return None
            
        except Exception as e:
            logger.error(f"Error searching technique by name '{name}': {e}")
            return None
    
    def get_tactics_for_technique(self, technique_id: str) -> List[str]:
        """
        Get tactics associated with a technique
        
        Args:
            technique_id: Technique ID
        
        Returns:
            List of tactic names
        """
        tech_data = self.enrich_technique(technique_id)
        if tech_data:
            return tech_data.get("tactics", [])
        return []
    
    def _parse_technique(self, technique: Dict) -> Dict[str, Any]:
        """Parse technique STIX object into simplified format"""
        
        # Extract external ID
        technique_id = ""
        external_refs = technique.get("external_references", [])
        for ref in external_refs:
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                break
        
        # Extract tactics (kill chain phases)
        tactics = []
        kill_chain = technique.get("kill_chain_phases", [])
        for phase in kill_chain:
            tactic = phase.get("phase_name", "")
            if tactic:
                # Convert from "initial-access" to "Initial Access"
                tactics.append(tactic.replace("-", " ").title())
        
        # Get data sources
        data_sources = []
        x_mitre_data_sources = technique.get("x_mitre_data_sources", [])
        if isinstance(x_mitre_data_sources, list):
            data_sources = x_mitre_data_sources
        
        # Get platforms
        platforms = technique.get("x_mitre_platforms", [])
        
        return {
            "technique_id": technique_id,
            "name": technique.get("name", ""),
            "description": technique.get("description", ""),
            "tactics": tactics,
            "platforms": platforms,
            "data_sources": data_sources,
            "detection": technique.get("x_mitre_detection", ""),
            "is_subtechnique": "." in technique_id,
            "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"
        }
    
    def get_all_tactics(self) -> List[Dict[str, str]]:
        """Get all MITRE ATT&CK tactics"""
        if not self.attack_data:
            return []
        
        try:
            tactics = self.attack_data.get_tactics(remove_revoked_deprecated=True)
            
            tactic_list = []
            for tactic in tactics:
                # Extract external ID
                tactic_id = ""
                external_refs = tactic.get("external_references", [])
                for ref in external_refs:
                    if ref.get("source_name") == "mitre-attack":
                        tactic_id = ref.get("external_id", "")
                        break
                
                tactic_list.append({
                    "tactic_id": tactic_id,
                    "name": tactic.get("name", ""),
                    "description": tactic.get("description", ""),
                    "short_name": tactic.get("x_mitre_shortname", "")
                })
            
            return tactic_list
            
        except Exception as e:
            logger.error(f"Error getting tactics: {e}")
            return []
    
    def search_techniques_by_keyword(self, keyword: str) -> List[Dict[str, Any]]:
        """
        Search techniques by keyword in name or description
        
        Args:
            keyword: Search keyword
        
        Returns:
            List of matching techniques
        """
        if not self.attack_data:
            return []
        
        try:
            techniques = self.attack_data.get_techniques(remove_revoked_deprecated=True)
            
            keyword_lower = keyword.lower()
            matches = []
            
            for technique in techniques:
                name = technique.get("name", "").lower()
                description = technique.get("description", "").lower()
                
                if keyword_lower in name or keyword_lower in description:
                    matches.append(self._parse_technique(technique))
            
            return matches
            
        except Exception as e:
            logger.error(f"Error searching techniques: {e}")
            return []
