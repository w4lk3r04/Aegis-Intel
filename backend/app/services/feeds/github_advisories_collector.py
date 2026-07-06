"""
GitHub Security Advisories collector
"""
from typing import List, Dict, Any
from datetime import datetime, timedelta
import logging

from app.services.feeds.base_collector import BaseFeedCollector

logger = logging.getLogger(__name__)


class GitHubAdvisoriesCollector(BaseFeedCollector):
    """Collect security advisories from GitHub"""
    
    GRAPHQL_URL = "https://api.github.com/graphql"
    
    async def collect(self) -> List[Dict[str, Any]]:
        """Collect recent GitHub security advisories"""
        all_items = []
        
        try:
            # GraphQL query to get advisories
            query = """
            query {
                securityVulnerabilities(first: 50, orderBy: {field: UPDATED_AT, direction: DESC}) {
                    nodes {
                        advisory {
                            ghsaId
                            summary
                            description
                            severity
                            publishedAt
                            updatedAt
                            references {
                                url
                            }
                            identifiers {
                                type
                                value
                            }
                        }
                        package {
                            name
                            ecosystem
                        }
                        vulnerableVersionRange
                        firstPatchedVersion {
                            identifier
                        }
                    }
                }
            }
            """
            
            headers = self.headers.copy()
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            
            import httpx
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.GRAPHQL_URL,
                    headers=headers,
                    json={"query": query},
                    timeout=60
                )
                response.raise_for_status()
                data = response.json()
            
            if not data or "data" not in data:
                self.log_collection(0, False, "No data received")
                return []
            
            vulnerabilities = data.get("data", {}).get("securityVulnerabilities", {}).get("nodes", [])
            
            for vuln in vulnerabilities:
                try:
                    item = self._parse_advisory(vuln)
                    if item:
                        all_items.append(item)
                except Exception as e:
                    logger.error(f"Error parsing advisory: {e}")
                    continue
            
            self.log_collection(len(all_items))
            return all_items
            
        except Exception as e:
            self.log_collection(0, False, str(e))
            return []
    
    def _parse_advisory(self, vuln: Dict) -> Dict[str, Any]:
        """Parse GitHub advisory into standard format"""
        advisory = vuln.get("advisory", {})
        package = vuln.get("package", {})
        
        # Extract CVE IDs
        cve_ids = []
        for identifier in advisory.get("identifiers", []):
            if identifier.get("type") == "CVE":
                cve_ids.append(identifier.get("value"))
        
        # Extract references
        references = []
        for ref in advisory.get("references", []):
            references.append(ref.get("url"))
        
        patched_version = vuln.get("firstPatchedVersion", {})
        
        return {
            "source": "GitHub Advisories",
            "source_id": advisory.get("ghsaId"),
            "ghsa_id": advisory.get("ghsaId"),
            "cve_ids": cve_ids,
            "title": advisory.get("summary"),
            "description": advisory.get("description"),
            "severity": advisory.get("severity"),
            "ecosystem": package.get("ecosystem"),
            "package_name": package.get("name"),
            "vulnerable_versions": vuln.get("vulnerableVersionRange"),
            "patched_version": patched_version.get("identifier") if patched_version else None,
            "published_date": advisory.get("publishedAt"),
            "updated_date": advisory.get("updatedAt"),
            "references": references,
            "raw": vuln
        }
