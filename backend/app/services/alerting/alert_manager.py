"""
Alert management and notification service
"""
from typing import Dict, Any, List, Optional
import logging
from datetime import datetime
import json

from app.core.config import settings
from app.services.alerting.email_notifier import EmailNotifier
from app.services.alerting.slack_notifier import SlackNotifier

logger = logging.getLogger(__name__)


class AlertManager:
    """Manage threat intelligence alerts and notifications"""
    
    def __init__(self):
        self.email_notifier = EmailNotifier()
        self.slack_notifier = SlackNotifier()
    
    async def create_alert(
        self,
        threat_data: Dict[str, Any],
        analysis: Dict[str, Any]
    ) -> Optional[Dict]:
        """
        Create an alert based on threat intelligence and analysis
        """
        try:
            # Determine severity based on relevance score
            relevance_score = analysis.get("score", 0)
            severity = self._calculate_severity(relevance_score)
            
            # Only create alerts for significant threats
            if relevance_score < settings.ALERT_MEDIUM_THRESHOLD:
                logger.info(f"Relevance score {relevance_score} below threshold, no alert created")
                return None
            
            # Build alert
            alert = {
                "title": self._generate_title(threat_data),
                "description": self._generate_description(threat_data, analysis),
                "severity": severity,
                "relevance_score": relevance_score,
                "source_type": threat_data.get("source"),
                "mitre_techniques": analysis.get("mitre_techniques", []),
                "affected_assets": self._identify_affected_assets(threat_data),
                "recommended_actions": analysis.get("recommended_actions", []),
                "business_impact": analysis.get("business_impact", ""),
                "likelihood": analysis.get("likelihood", ""),
                "metadata": {
                    "executive_summary": analysis.get("executive_summary", ""),
                    "technical_summary": analysis.get("technical_summary", ""),
                    "risk_factors": analysis.get("risk_factors", [])
                }
            }
            
            # Send notifications
            await self._send_notifications(alert)
            
            return alert
            
        except Exception as e:
            logger.error(f"Alert creation failed: {e}")
            return None
    
    def _calculate_severity(self, relevance_score: int) -> str:
        """Calculate alert severity from relevance score"""
        if relevance_score >= settings.ALERT_CRITICAL_THRESHOLD:
            return "critical"
        elif relevance_score >= settings.ALERT_HIGH_THRESHOLD:
            return "high"
        elif relevance_score >= settings.ALERT_MEDIUM_THRESHOLD:
            return "medium"
        else:
            return "low"
    
    def _generate_title(self, threat_data: Dict) -> str:
        """Generate alert title"""
        title = threat_data.get("title", "Security Alert")
        
        # Add CVE ID if available
        if threat_data.get("cve_id"):
            return f"{threat_data['cve_id']}: {title}"
        
        # Add threat type
        if threat_data.get("threat_type"):
            return f"{threat_data['threat_type'].title()}: {title}"
        
        return title
    
    def _generate_description(self, threat_data: Dict, analysis: Dict) -> str:
        """Generate alert description"""
        parts = []
        
        # Executive summary
        if analysis.get("executive_summary"):
            parts.append(analysis["executive_summary"])
        elif threat_data.get("description"):
            desc = threat_data["description"]
            parts.append(desc[:500] + "..." if len(desc) > 500 else desc)
        
        # Key details
        details = []
        
        if threat_data.get("cvss_score"):
            details.append(f"CVSS: {threat_data['cvss_score']}")
        
        if threat_data.get("is_kev"):
            details.append("⚠️ Listed in CISA KEV")
        
        if threat_data.get("exploits"):
            details.append(f"Public exploits available")
        
        if details:
            parts.append("\n\nKey Details: " + " | ".join(details))
        
        return "\n".join(parts)
    
    def _identify_affected_assets(self, threat_data: Dict) -> List[str]:
        """Identify affected organizational assets"""
        affected = []
        
        # Check tech stack
        tech_stack = [t.strip() for t in settings.ORG_TECH_STACK.split(",")]
        affected_products = threat_data.get("affected_products", [])
        
        for product in affected_products:
            product_lower = str(product).lower()
            for tech in tech_stack:
                if tech.lower() in product_lower:
                    affected.append(tech)
        
        # Check package name
        package_name = threat_data.get("package_name", "")
        if package_name:
            for tech in tech_stack:
                if tech.lower() in package_name.lower():
                    affected.append(package_name)
        
        return list(set(affected))
    
    async def _send_notifications(self, alert: Dict):
        """Send notifications through configured channels"""
        severity = alert["severity"]
        
        # Determine which channels to notify based on severity
        notify_email = severity in ["critical", "high"]
        notify_slack = severity in ["critical", "high", "medium"]
        
        # Email notification
        if notify_email and settings.SMTP_HOST:
            try:
                await self.email_notifier.send_alert(alert)
                alert["notified_via_email"] = True
            except Exception as e:
                logger.error(f"Email notification failed: {e}")
                alert["notified_via_email"] = False
        
        # Slack notification
        if notify_slack and settings.SLACK_WEBHOOK_URL:
            try:
                await self.slack_notifier.send_alert(alert)
                alert["notified_via_slack"] = True
            except Exception as e:
                logger.error(f"Slack notification failed: {e}")
                alert["notified_via_slack"] = False
