"""
Indicator of Attack (IoA) Analyzer — identifies behavioral attack patterns
from raw intelligence and maps them to MITRE ATT&CK techniques.
"""
from typing import List, Dict, Any, Optional
import logging
import re
from datetime import datetime

logger = logging.getLogger(__name__)

# Behavioral pattern signatures
BEHAVIORAL_PATTERNS = [
    {
        "name": "Living-off-the-land binary execution",
        "technique_id": "T1059.001",
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "kill_chain": "delivery",
        "keywords": ["powershell", "cmd.exe", "wmic", "mshta", "rundll32", "regsvr32"],
    },
    {
        "name": "Credential dumping via LSASS",
        "technique_id": "T1003.001",
        "technique_name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "kill_chain": "exploitation",
        "keywords": ["lsass", "mimikatz", "procdump", "sekurlsa", "comsvcs"],
    },
    {
        "name": "Data exfiltration over C2 channel",
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "kill_chain": "actions_on_objectives",
        "keywords": ["exfiltrat", "upload", "data steal", "compress", "archive"],
    },
    {
        "name": "Phishing with credential harvesting",
        "technique_id": "T1566.002",
        "technique_name": "Spearphishing Link",
        "tactic": "Initial Access",
        "kill_chain": "delivery",
        "keywords": ["phishing", "credential harvest", "login page", "fake login"],
    },
    {
        "name": "Ransomware deployment and encryption",
        "technique_id": "T1486",
        "technique_name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "kill_chain": "actions_on_objectives",
        "keywords": ["ransomware", "encrypt", "lockbit", "blackcat", "locker"],
    },
    {
        "name": "Web shell deployment on server",
        "technique_id": "T1505.003",
        "technique_name": "Server Software Component: Web Shell",
        "tactic": "Persistence",
        "kill_chain": "installation",
        "keywords": ["webshell", "web shell", "backdoor.php", "cmd.aspx", "shell.jsp"],
    },
    {
        "name": "Brute force credential access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "kill_chain": "exploitation",
        "keywords": ["brute force", "password spray", "credential stuff", "login attempt"],
    },
]


class IoAAnalyzer:
    """Identify Indicators of Attack from intelligence data."""

    async def analyze_text(self, text: str, source: str = "unknown") -> List[Dict[str, Any]]:
        """Analyze text content for behavioral attack patterns."""
        detected = []
        text_lower = text.lower()

        for pattern in BEHAVIORAL_PATTERNS:
            matched_keywords = [kw for kw in pattern["keywords"] if kw in text_lower]
            if matched_keywords:
                detected.append({
                    "pattern_name": pattern["name"],
                    "mitre_technique_id": pattern["technique_id"],
                    "mitre_technique_name": pattern["technique_name"],
                    "mitre_tactic": pattern["tactic"],
                    "kill_chain_phase": pattern["kill_chain"],
                    "matched_keywords": matched_keywords,
                    "confidence": min(len(matched_keywords) * 20, 95),
                    "source": source,
                    "detected_at": datetime.utcnow().isoformat(),
                })

        return detected

    async def analyze_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze an alert for embedded attack patterns."""
        text = f"{alert_data.get('title', '')} {alert_data.get('description', '')}"
        patterns = await self.analyze_text(text, alert_data.get("source", "alert"))

        severity_score = max((p["confidence"] for p in patterns), default=0)

        return {
            "alert_id": alert_data.get("id"),
            "patterns_detected": patterns,
            "pattern_count": len(patterns),
            "max_confidence": severity_score,
            "suggested_severity": "critical" if severity_score >= 80 else "high" if severity_score >= 60 else "medium" if severity_score >= 40 else "low",
            "analyzed_at": datetime.utcnow().isoformat(),
        }

    async def build_ioa_chain(self, ioc_value: str, alert_data: Dict, actor_data: Optional[Dict] = None) -> Dict:
        """Build an evidence chain: IOC → IoA → TTP → Actor."""
        text = f"{ioc_value} {alert_data.get('title', '')} {alert_data.get('description', '')}"
        patterns = await self.analyze_text(text)

        chain = {
            "ioc": ioc_value,
            "alerts": [alert_data.get("id")],
            "indicators_of_attack": patterns,
            "techniques": list(set(p["mitre_technique_id"] for p in patterns)),
            "tactics": list(set(p["mitre_tactic"] for p in patterns)),
            "actor_attribution": {
                "actor_name": actor_data.get("name") if actor_data else "Unattributed",
                "confidence": actor_data.get("confidence", 0) if actor_data else 0,
            },
            "chain_complete": actor_data is not None and len(patterns) > 0,
        }

        return chain
