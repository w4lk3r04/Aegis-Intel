"""
Email notification service
"""
from typing import Dict, Any
import logging
import aiosmtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from app.core.config import settings

logger = logging.getLogger(__name__)


class EmailNotifier:
    """Send alerts via email"""
    
    SEVERITY_LABELS = {
        "critical": "🔴 CRITICAL",
        "high": "🟠 HIGH",
        "medium": "🟡 MEDIUM",
        "low": "🔵 LOW"
    }
    
    async def send_alert(self, alert: Dict[str, Any]):
        """Send alert via email"""
        if not settings.SMTP_HOST:
            logger.warning("SMTP not configured")
            return
        
        try:
            message = self._build_email(alert)
            
            await aiosmtplib.send(
                message,
                hostname=settings.SMTP_HOST,
                port=settings.SMTP_PORT,
                username=settings.SMTP_USER,
                password=settings.SMTP_PASSWORD,
                start_tls=True
            )
            
            logger.info(f"Email sent for alert: {alert['title']}")
            
        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            raise
    
    def _build_email(self, alert: Dict) -> MIMEMultipart:
        """Build email message"""
        severity = alert["severity"]
        severity_label = self.SEVERITY_LABELS.get(severity, severity.upper())
        
        # Create message
        message = MIMEMultipart("alternative")
        message["Subject"] = f"[TIP] {severity_label}: {alert['title']}"
        message["From"] = settings.SMTP_FROM
        message["To"] = settings.SMTP_USER  # TODO: Support multiple recipients
        
        # Create text and HTML parts
        text_body = self._create_text_body(alert, severity_label)
        html_body = self._create_html_body(alert, severity_label)
        
        message.attach(MIMEText(text_body, "plain"))
        message.attach(MIMEText(html_body, "html"))
        
        return message
    
    def _create_text_body(self, alert: Dict, severity_label: str) -> str:
        """Create plain text email body"""
        lines = [
            f"Threat Intelligence Platform Alert",
            f"=" * 50,
            f"",
            f"Severity: {severity_label}",
            f"Relevance Score: {alert['relevance_score']}/100",
            f"",
            f"Title: {alert['title']}",
            f"",
            f"Description:",
            alert['description'],
            f"",
        ]
        
        if alert.get("affected_assets"):
            lines.append(f"Affected Assets: {', '.join(alert['affected_assets'])}")
            lines.append("")
        
        if alert.get("recommended_actions"):
            lines.append("Recommended Actions:")
            for action in alert["recommended_actions"]:
                lines.append(f"  • {action}")
            lines.append("")
        
        return "\n".join(lines)
    
    def _create_html_body(self, alert: Dict, severity_label: str) -> str:
        """Create HTML email body"""
        severity = alert["severity"]
        colors = {
            "critical": "#DC143C",
            "high": "#FF6347",
            "medium": "#FFA500",
            "low": "#4682B4"
        }
        color = colors.get(severity, "#808080")
        
        html = f"""
<html>
<head>
<style>
body {{ font-family: Arial, sans-serif; }}
.header {{ background-color: {color}; color: white; padding: 20px; }}
.content {{ padding: 20px; }}
.severity {{ font-size: 24px; font-weight: bold; }}
.score {{ font-size: 18px; margin-top: 10px; }}
.section {{ margin-top: 20px; }}
.section-title {{ font-weight: bold; margin-bottom: 10px; }}
ul {{ list-style-type: none; padding-left: 0; }}
li {{ padding: 5px 0; }}
</style>
</head>
<body>
<div class="header">
<div class="severity">{severity_label}</div>
<div>{alert['title']}</div>
<div class="score">Relevance Score: {alert['relevance_score']}/100</div>
</div>
<div class="content">
<div class="section">
<div class="section-title">Description:</div>
<p>{alert['description']}</p>
</div>
"""
        
        if alert.get("affected_assets"):
            html += f"""
<div class="section">
<div class="section-title">Affected Assets:</div>
<p>{', '.join(alert['affected_assets'])}</p>
</div>
"""
        
        if alert.get("recommended_actions"):
            html += """
<div class="section">
<div class="section-title">Recommended Actions:</div>
<ul>
"""
            for action in alert["recommended_actions"]:
                html += f"<li>• {action}</li>\n"
            html += "</ul></div>"
        
        html += """
</div>
</body>
</html>
"""
        return html
