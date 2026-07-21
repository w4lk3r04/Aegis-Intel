"""
Zero-day Monitor — correlates CVE data with exploitation signals to flag zero-day threats.
Uses CISA KEV, EPSS, and exploit disclosure timelines.
"""
from typing import List, Dict, Any, Optional
import logging
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class ZeroDayMonitor:
    """Monitor for unpatched CVEs with active exploitation evidence."""

    def __init__(self):
        self.zero_day_window_days = 90

    async def evaluate_vulnerability(self, vuln_data: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate if a vulnerability qualifies as a zero-day threat."""
        cve_id = vuln_data.get("cve_id", "Unknown")
        is_kev = vuln_data.get("is_kev", False)
        epss_score = vuln_data.get("epss_score", 0)
        has_patch = vuln_data.get("has_patch", False)
        has_exploit = vuln_data.get("has_exploit", False)
        days_since_disclosure = vuln_data.get("days_since_disclosure", 999)

        zero_day_score = 0
        reasons = []

        # CVE is in CISA KEV = actively exploited
        if is_kev:
            zero_day_score += 40
            reasons.append("Listed in CISA Known Exploited Vulnerabilities")

        # High EPSS = high probability of exploitation
        if epss_score > 0.9:
            zero_day_score += 30
            reasons.append(f"EPSS score > 0.9 ({epss_score:.3f})")
        elif epss_score > 0.5:
            zero_day_score += 15
            reasons.append(f"EPSS score > 0.5 ({epss_score:.3f})")

        # Exploit proof-of-concept available
        if has_exploit:
            zero_day_score += 20
            reasons.append("Public exploit proof-of-concept available")

        # No patch available + recent disclosure = dangerous
        if not has_patch and days_since_disclosure < self.zero_day_window_days:
            zero_day_score += 25
            reasons.append("No patch available within window")
        elif not has_patch:
            zero_day_score += 10
            reasons.append("No patch available")

        # Very recent disclosure + no patch = highest risk
        if not has_patch and days_since_disclosure < 14 and (is_kev or epss_score > 0.7):
            zero_day_score += 15
            reasons.append("CRITICAL: Unpatched <14 days with active exploitation")

        is_zero_day = zero_day_score >= 50

        return {
            "cve_id": cve_id,
            "is_zero_day": is_zero_day,
            "zero_day_score": min(zero_day_score, 100),
            "exploitation_status": "in_wild" if is_kev else "confirmed" if has_exploit else "suspected" if epss_score > 0.5 else "none",
            "reasons": reasons,
            "evaluated_at": datetime.utcnow().isoformat(),
            "recommended_action": self._recommend_action(zero_day_score, has_patch),
        }

    def _recommend_action(self, score: int, has_patch: bool) -> str:
        if score >= 70 and not has_patch:
            return "IMMEDIATE: Apply mitigation controls, monitor for exploitation, prepare incident response"
        elif score >= 50:
            return "HIGH: Prioritize patching, monitor threat intelligence feeds"
        elif score >= 30:
            return "MEDIUM: Schedule patching within normal cycle, monitor for changes"
        return "LOW: Track as part of regular vulnerability management"
