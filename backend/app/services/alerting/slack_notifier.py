"""
Slack notification service
"""
from typing import Dict, Any
import logging
import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)


class SlackNotifier:
    """Send alerts to Slack"""
    
    SEVERITY_COLORS = {
        "critical": "#DC143C",  # Crimson
        "high": "#FF6347",      # Tomato
        "medium": "#FFA500",    # Orange
        "low": "#4682B4"        # Steel Blue
    }
    
    SEVERITY_EMOJI = {
        "critical": "🔴",
        "high": "🟠",
        "medium": "🟡",
        "low": "🔵"
    }
    
    async def send_alert(self, alert: Dict[str, Any]):
        """Send alert to Slack via webhook"""
        if not settings.SLACK_WEBHOOK_URL:
            logger.warning("Slack webhook URL not configured")
            return
        
        try:
            payload = self._build_slack_message(alert)
            
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    settings.SLACK_WEBHOOK_URL,
                    json=payload,
                    timeout=10
                )
                response.raise_for_status()
                
            logger.info(f"Slack notification sent for alert: {alert['title']}")
            
        except Exception as e:
            logger.error(f"Failed to send Slack notification: {e}")
            raise
    
    def _build_slack_message(self, alert: Dict) -> Dict:
        """Build Slack message payload"""
        severity = alert["severity"]
        emoji = self.SEVERITY_EMOJI.get(severity, "⚪")
        color = self.SEVERITY_COLORS.get(severity, "#808080")
        
        # Build fields
        fields = [
            {
                "title": "Severity",
                "value": f"{emoji} {severity.upper()}",
                "short": True
            },
            {
                "title": "Relevance Score",
                "value": f"{alert['relevance_score']}/100",
                "short": True
            }
        ]
        
        if alert.get("source_type"):
            fields.append({
                "title": "Source",
                "value": alert["source_type"],
                "short": True
            })
        
        if alert.get("affected_assets"):
            fields.append({
                "title": "Affected Assets",
                "value": ", ".join(alert["affected_assets"]),
                "short": False
            })
        
        # Build attachment
        attachment = {
            "fallback": f"{severity.upper()}: {alert['title']}",
            "color": color,
            "title": alert["title"],
            "text": alert["description"],
            "fields": fields,
            "footer": "Threat Intelligence Platform",
            "ts": int(datetime.now().timestamp())
        }
        
        # Add actions for recommended response
        if alert.get("recommended_actions"):
            actions_text = "\n".join([f"• {action}" for action in alert["recommended_actions"][:3]])
            attachment["fields"].append({
                "title": "Recommended Actions",
                "value": actions_text,
                "short": False
            })
        
        return {
            "text": f"{emoji} *New Security Alert*",
            "attachments": [attachment]
        }


from datetime import datetime
