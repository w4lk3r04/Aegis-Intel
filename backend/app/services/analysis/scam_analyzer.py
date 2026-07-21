"""
Scam Network Analyzer — clusters phishing/scam domains by shared infrastructure patterns
to identify criminal operations and link them to threat actor groups.
"""
from typing import List, Dict, Any, Optional
import logging
from collections import defaultdict
from datetime import datetime

logger = logging.getLogger(__name__)


class ScamAnalyzer:
    """Analyze and cluster scam domains to identify criminal networks."""

    INFRASTRUCTURE_WEIGHTS = {
        "same_ip": 40,
        "same_hosting": 25,
        "same_registrar": 15,
        "same_ssl_issuer": 10,
        "same_nameserver": 10,
    }

    def __init__(self):
        self.clusters: Dict[str, Dict] = {}

    async def analyze_domains(self, domains: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Cluster scam domains by shared infrastructure and return clusters."""
        if len(domains) < 2:
            return []

        clusters = []
        assigned = set()

        for i, a in enumerate(domains):
            if a.get("domain") in assigned:
                continue

            cluster = {
                "id": f"scam-cluster-{datetime.utcnow().strftime('%Y%m%d')}-{i}",
                "domains": [a.get("domain")],
                "hosting_providers": {a.get("hosting_provider")} if a.get("hosting_provider") else set(),
                "registrars": {a.get("registrar")} if a.get("registrar") else set(),
                "ssl_issuers": {a.get("ssl_issuer")} if a.get("ssl_issuer") else set(),
                "ip_addresses": {a.get("ip")} if a.get("ip") else set(),
                "countries": {a.get("country")} if a.get("country") else set(),
                "first_seen": a.get("first_seen"),
                "last_seen": a.get("last_seen"),
                "severity": "medium",
            }

            for j, b in enumerate(domains[i + 1:], i + 1):
                if b.get("domain") in assigned:
                    continue

                score = self._similarity_score(a, b)
                if score >= 50:
                    cluster["domains"].append(b.get("domain"))
                    if b.get("hosting_provider"):
                        cluster["hosting_providers"].add(b.get("hosting_provider"))
                    if b.get("registrar"):
                        cluster["registrars"].add(b.get("registrar"))
                    if b.get("ssl_issuer"):
                        cluster["ssl_issuers"].add(b.get("ssl_issuer"))
                    if b.get("ip"):
                        cluster["ip_addresses"].add(b.get("ip"))
                    if b.get("country"):
                        cluster["countries"].add(b.get("country"))
                    assigned.add(b.get("domain"))

            cluster["domain_count"] = len(cluster["domains"])
            cluster["hosting_provider"] = next(iter(cluster["hosting_providers"])) if cluster["hosting_providers"] else None
            cluster["registrar"] = next(iter(cluster["registrars"])) if cluster["registrars"] else None
            cluster["ssl_issuer"] = next(iter(cluster["ssl_issuers"])) if cluster["ssl_issuers"] else None

            # Convert sets to lists for serialization
            cluster["hosting_providers"] = list(cluster["hosting_providers"])
            cluster["registrars"] = list(cluster["registrars"])
            cluster["ssl_issuers"] = list(cluster["ssl_issuers"])
            cluster["ip_addresses"] = list(cluster["ip_addresses"])
            cluster["countries"] = list(cluster["countries"])

            cluster["severity"] = "critical" if cluster["domain_count"] >= 20 else "high" if cluster["domain_count"] >= 10 else "medium"

            clusters.append(cluster)
            assigned.add(a.get("domain"))

        return clusters

    def _similarity_score(self, a: Dict, b: Dict) -> int:
        """Calculate infrastructure similarity score between two domains."""
        score = 0

        if a.get("ip") and a.get("ip") == b.get("ip"):
            score += self.INFRASTRUCTURE_WEIGHTS["same_ip"]
        if a.get("hosting_provider") and a.get("hosting_provider") == b.get("hosting_provider"):
            score += self.INFRASTRUCTURE_WEIGHTS["same_hosting"]
        if a.get("registrar") and a.get("registrar") == b.get("registrar"):
            score += self.INFRASTRUCTURE_WEIGHTS["same_registrar"]
        if a.get("ssl_issuer") and a.get("ssl_issuer") == b.get("ssl_issuer"):
            score += self.INFRASTRUCTURE_WEIGHTS["same_ssl_issuer"]

        return score
