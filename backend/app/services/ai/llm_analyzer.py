"""
LLM-powered threat analysis using Ollama
"""
from typing import Dict, Any, Optional
import logging
import httpx
import json

from app.core.config import settings

logger = logging.getLogger(__name__)


class LLMAnalyzer:
    """Use local LLM for threat intelligence analysis"""
    
    def __init__(self):
        self.base_url = settings.OLLAMA_URL
        self.model = settings.OLLAMA_MODEL
        logger.info(f"LLMAnalyzer initialized with URL={self.base_url}, Model={self.model}")
    
    async def analyze_threat(self, threat_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze threat intelligence using LLM
        Returns: dict with executive summary, technical summary, and analysis
        """
        try:
            # Prepare context
            context = self._prepare_context(threat_data)
            
            # Generate executive summary
            executive_summary = await self._generate_executive_summary(context)
            
            # Generate technical summary
            technical_summary = await self._generate_technical_summary(context)
            
            # Extract MITRE ATT&CK techniques
            mitre_techniques = await self._extract_mitre_techniques(context)
            
            return {
                "executive_summary": executive_summary,
                "technical_summary": technical_summary,
                "mitre_techniques": mitre_techniques,
                "llm_processed": True
            }
            
        except Exception as e:
            logger.error(f"LLM analysis failed: {e}")
            return {
                "executive_summary": self._fallback_executive_summary(threat_data),
                "technical_summary": self._fallback_technical_summary(threat_data),
                "mitre_techniques": [],
                "llm_processed": False
            }
    
    def _prepare_context(self, threat_data: Dict) -> str:
        """Prepare context for LLM"""
        context_parts = []
        
        if threat_data.get("title"):
            context_parts.append(f"Title: {threat_data['title']}")
        
        if threat_data.get("description"):
            context_parts.append(f"Description: {threat_data['description']}")
        
        if threat_data.get("severity"):
            context_parts.append(f"Severity: {threat_data['severity']}")
        
        if threat_data.get("cvss_score"):
            context_parts.append(f"CVSS Score: {threat_data['cvss_score']}")
        
        if threat_data.get("affected_products"):
            products = ", ".join(threat_data["affected_products"][:5])
            context_parts.append(f"Affected Products: {products}")
        
        if threat_data.get("indicators"):
            context_parts.append(f"IOC Count: {len(threat_data['indicators'])}")
        
        return "\n".join(context_parts)
    
    async def _generate_executive_summary(self, context: str) -> str:
        """Generate executive summary"""
        prompt = f"""You are a cybersecurity analyst. Create a brief executive summary (2-3 sentences) 
of this threat intelligence for business leaders. Focus on business impact and urgency.

Threat Information:
{context}

Executive Summary:"""
        
        response = await self._query_llm(prompt, max_tokens=150)
        return response.strip() if response else "Executive summary not available"
    
    async def _generate_technical_summary(self, context: str) -> str:
        """Generate technical summary"""
        prompt = f"""You are a cybersecurity analyst. Create a technical summary (3-4 sentences) 
of this threat intelligence for security teams. Include attack vectors, affected systems, and mitigation guidance.

Threat Information:
{context}

Technical Summary:"""
        
        response = await self._query_llm(prompt, max_tokens=200)
        return response.strip() if response else "Technical summary not available"
    
    async def _extract_mitre_techniques(self, context: str) -> list:
        """Extract MITRE ATT&CK techniques"""
        prompt = f"""Based on this threat intelligence, identify relevant MITRE ATT&CK technique IDs.
Return only the technique IDs (e.g., T1190, T1059) as a comma-separated list.

Threat Information:
{context}

MITRE ATT&CK Technique IDs:"""
        
        response = await self._query_llm(prompt, max_tokens=100)
        
        if response:
            # Extract technique IDs
            techniques = []
            for part in response.split(","):
                part = part.strip()
                if part.startswith("T") and len(part) >= 5:
                    techniques.append(part[:6])  # T1234 or T1234.001
            return techniques
        
        return []
    
    async def _query_llm(self, prompt: str, max_tokens: int = 200) -> Optional[str]:
        """Query Ollama LLM"""
        try:
            url = f"{self.base_url}/api/generate"
            payload = {
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "num_predict": max_tokens,
                    "temperature": 0.3
                }
            }
            
            logger.debug(f"Querying LLM at {url} with model {self.model}")
            
            async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
                response = await client.post(url, json=payload)
                
                logger.debug(f"LLM response status: {response.status_code}")
                
                response.raise_for_status()
                data = response.json()
                return data.get("response", "")
                
        except httpx.HTTPStatusError as e:
            logger.error(f"LLM HTTP error {e.response.status_code}: {e.response.text[:200]}")
            return None
        except Exception as e:
            logger.error(f"LLM query failed: {e}", exc_info=True)
            return None
    
    def _fallback_executive_summary(self, threat_data: Dict) -> str:
        """Fallback executive summary without LLM"""
        title = threat_data.get("title", "Security threat")
        severity = threat_data.get("severity", "Unknown")
        return f"{title} - {severity} severity threat detected. Review and assess potential impact to organization."
    
    def _fallback_technical_summary(self, threat_data: Dict) -> str:
        """Fallback technical summary without LLM"""
        description = threat_data.get("description", "No description available")
        return description[:300] + "..." if len(description) > 300 else description
