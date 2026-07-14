"""
AI-powered relevance scoring based on organization context
"""
from typing import Dict, Any
import logging
from app.core.config import settings

logger = logging.getLogger(__name__)


class RelevanceScorer:
    """Score threat intelligence relevance to organization"""
    
    def __init__(self):
        self.org_context = {
            "name": settings.ORG_NAME,
            "countries": [c.strip() for c in settings.ORG_COUNTRIES.split(",")],
            "tech_stack": [t.strip() for t in settings.ORG_TECH_STACK.split(",")],
            "domains": [d.strip() for d in settings.ORG_DOMAINS.split(",")],
            "assets": [a.strip() for a in settings.ORG_CRITICAL_ASSETS.split(",")]
        }
    
    def score(self, threat_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate relevance score (0-100) based on organization context
        Returns: dict with score, reasoning, and risk factors
        """
        score = 0
        risk_factors = []
        reasoning = []
        
        # Geographic relevance (0-20 points)
        geo_score, geo_factors = self._score_geographic(threat_data)
        score += geo_score
        risk_factors.extend(geo_factors)
        if geo_score > 0:
            reasoning.append(f"Geographic match ({geo_score} points)")
        
        # Technology stack relevance (0-30 points)
        tech_score, tech_factors = self._score_technology(threat_data)
        score += tech_score
        risk_factors.extend(tech_factors)
        if tech_score > 0:
            reasoning.append(f"Technology stack impact ({tech_score} points)")
        
        # Threat severity (0-25 points)
        severity_score, severity_factors = self._score_severity(threat_data)
        score += severity_score
        risk_factors.extend(severity_factors)
        if severity_score > 0:
            reasoning.append(f"Threat severity ({severity_score} points)")
        
        # Exploit availability (0-15 points)
        exploit_score, exploit_factors = self._score_exploitability(threat_data)
        score += exploit_score
        risk_factors.extend(exploit_factors)
        if exploit_score > 0:
            reasoning.append(f"Exploit availability ({exploit_score} points)")
        
        # Asset targeting (0-10 points)
        asset_score, asset_factors = self._score_assets(threat_data)
        score += asset_score
        risk_factors.extend(asset_factors)
        if asset_score > 0:
            reasoning.append(f"Critical asset targeting ({asset_score} points)")
        
        # Normalize to 0-100
        final_score = min(score, 100)
        
        return {
            "score": final_score,
            "confidence": self._calculate_confidence(threat_data),
            "risk_factors": risk_factors,
            "reasoning": reasoning,
            "business_impact": self._determine_impact(final_score),
            "likelihood": self._determine_likelihood(threat_data),
            "recommended_actions": self._generate_recommendations(final_score, risk_factors)
        }
    
    def _score_geographic(self, threat_data: Dict) -> tuple:
        """Score geographic relevance"""
        score = 0
        factors = []
        
        # Check targeted countries
        targeted_countries = threat_data.get("targeted_countries", [])
        target_countries = threat_data.get("target_countries", [])
        country = threat_data.get("country", "")
        
        all_targets = targeted_countries + target_countries
        if country:
            all_targets.append(country)
        
        for target in all_targets:
            if any(org_country.lower() in str(target).lower() 
                   for org_country in self.org_context["countries"]):
                score = 20
                factors.append(f"Targets organizations in {target}")
                break
        
        return score, factors
    
    def _score_technology(self, threat_data: Dict) -> tuple:
        """Score technology stack relevance"""
        score = 0
        factors = []
        
        # Check affected products/technologies
        affected_products = threat_data.get("affected_products", [])
        package_name = threat_data.get("package_name", "")
        ecosystem = threat_data.get("ecosystem", "")
        vendor_project = threat_data.get("vendor_project", "")
        
        all_tech = affected_products + [package_name, ecosystem, vendor_project]
        
        for tech in all_tech:
            tech_str = str(tech).lower()
            for org_tech in self.org_context["tech_stack"]:
                if org_tech.lower() in tech_str:
                    score = 30
                    factors.append(f"Affects {org_tech} in tech stack")
                    break
            if score > 0:
                break
        
        # Check for common web technologies
        if score == 0:
            common_web_tech = ["postgresql", "node", "javascript", "react", "docker", "nginx"]
            for tech in common_web_tech:
                if any(tech in str(t).lower() for t in all_tech):
                    score = 15
                    factors.append(f"Affects common web technology: {tech}")
                    break
        
        return score, factors
    
    def _score_severity(self, threat_data: Dict) -> tuple:
        """Score based on threat severity"""
        score = 0
        factors = []
        
        # CVSS score
        cvss_score = threat_data.get("cvss_score", 0)
        if cvss_score:
            if cvss_score >= 9.0:
                score = 25
                factors.append(f"Critical CVSS score: {cvss_score}")
            elif cvss_score >= 7.0:
                score = 20
                factors.append(f"High CVSS score: {cvss_score}")
            elif cvss_score >= 4.0:
                score = 10
                factors.append(f"Medium CVSS score: {cvss_score}")
        
        # String severity
        severity = str(threat_data.get("severity", "")).upper()
        if not score and severity:
            if severity in ["CRITICAL", "HIGH"]:
                score = 20
                factors.append(f"{severity} severity threat")
            elif severity == "MEDIUM":
                score = 10
                factors.append(f"{severity} severity threat")
        
        return score, factors
    
    def _score_exploitability(self, threat_data: Dict) -> tuple:
        """Score based on exploit availability"""
        score = 0
        factors = []
        
        # Check if in CISA KEV
        if threat_data.get("is_kev"):
            score = 15
            factors.append("Listed in CISA Known Exploited Vulnerabilities")
        
        # Check for public exploits
        exploits = threat_data.get("exploits", [])
        if exploits and len(exploits) > 0:
            score = 15
            factors.append(f"{len(exploits)} public exploit(s) available")
        
        # Check EPSS score
        epss_score = threat_data.get("epss_score", 0)
        if epss_score and epss_score > 0.5:
            score = max(score, 12)
            factors.append(f"High EPSS score: {epss_score:.2f}")
        
        # Ransomware
        if threat_data.get("threat_type") == "ransomware":
            score = 15
            factors.append("Active ransomware campaign")
        
        return score, factors
    
    def _score_assets(self, threat_data: Dict) -> tuple:
        """Score based on asset targeting"""
        score = 0
        factors = []
        
        # Check if affects critical assets
        affected_assets = threat_data.get("affected_assets", [])
        for asset in affected_assets:
            if any(critical in str(asset).lower() 
                   for critical in self.org_context["assets"]):
                score = 10
                factors.append(f"Affects critical asset: {asset}")
                break
        
        return score, factors
    
    def _calculate_confidence(self, threat_data: Dict) -> int:
        """Calculate confidence in the threat data"""
        confidence = threat_data.get("confidence", 50)
        
        # Boost confidence for official sources
        source = threat_data.get("source", "").lower()
        if any(official in source for official in ["cisa", "nvd", "microsoft", "github"]):
            confidence = min(confidence + 20, 100)
        
        return confidence
    
    def _determine_impact(self, score: int) -> str:
        """Determine business impact level"""
        if score >= 80:
            return "CRITICAL - Immediate threat to operations"
        elif score >= 60:
            return "HIGH - Significant risk to business"
        elif score >= 40:
            return "MEDIUM - Moderate risk to operations"
        elif score >= 20:
            return "LOW - Limited business impact"
        else:
            return "MINIMAL - Low relevance to organization"
    
    def _determine_likelihood(self, threat_data: Dict) -> str:
        """Determine likelihood of exploitation"""
        if threat_data.get("is_kev"):
            return "VERY HIGH - Active exploitation confirmed"
        
        exploits = threat_data.get("exploits", [])
        if exploits:
            return "HIGH - Public exploits available"
        
        epss_score = threat_data.get("epss_score", 0)
        if epss_score > 0.5:
            return "HIGH - High exploitation probability"
        elif epss_score > 0.2:
            return "MEDIUM - Moderate exploitation probability"
        
        return "LOW - Limited exploitation indicators"
    
    def _generate_recommendations(self, score: int, risk_factors: list) -> list:
        """Generate recommended actions"""
        recommendations = []
        
        if score >= 80:
            recommendations.append("URGENT: Assess exposure immediately")
            recommendations.append("Initiate incident response procedures")
            recommendations.append("Consider emergency patching or mitigation")
        elif score >= 60:
            recommendations.append("Prioritize vulnerability assessment")
            recommendations.append("Review affected systems and dependencies")
            recommendations.append("Plan patching within 24-48 hours")
        elif score >= 40:
            recommendations.append("Include in next patch cycle")
            recommendations.append("Monitor for exploit development")
            recommendations.append("Review security controls")
        else:
            recommendations.append("Monitor for updates")
            recommendations.append("Include in routine security assessment")
        
        return recommendations
