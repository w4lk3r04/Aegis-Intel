"""
LLM-powered threat analysis using Ollama
"""
from typing import Dict, Any, Optional
import logging
import httpx
import json
import re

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

    async def generate_strategy(
        self,
        material: str,
        evidence_context: str,
        focus: str = "threat intelligence strategy",
    ) -> Dict[str, Any]:
        """
        Generate a comprehensive, SOC L1-accessible threat strategy report.

        Phase 4 — Prompt Engineering (QUICKSTART.md):
          Role defined, goal explicit, context provided, output schema enforced,
          language calibrated for SOC L1 analyst (plain English, no jargon).
        """
        prompt = f"""You are a senior cybersecurity analyst writing a threat intelligence
briefing for a SOC Level 1 analyst. Use plain, clear English. Avoid unexplained jargon.
Every step must be specific and immediately actionable.

FOCUS: {focus}

SUBMITTED MATERIAL:
{material or "No specific material submitted — use retrieved evidence only."}

RETRIEVED INTERNAL EVIDENCE:
{evidence_context}

Write a comprehensive briefing with ALL of the following sections.
Return valid JSON only — no markdown fences, no extra text.

{{
  "strategy_title": "Short descriptive title (max 12 words)",
  "threat_level": "CRITICAL | HIGH | MEDIUM | LOW",
  "objective": "One sentence: what this briefing helps the analyst do",
  "executive_summary": "3-5 plain-English sentences explaining what the threat is, why it matters to the organisation, and what must happen now. No jargon.",
  "what_is_happening": "2-3 sentences describing the attack or vulnerability in simple terms a non-technical manager can understand",
  "who_is_affected": "Which systems, products, teams or user groups are at risk",
  "mitigation_plan": [
    {{
      "step": 1,
      "action": "Exact action to take (e.g. 'Apply Microsoft patch KB5034441')",
      "why": "Plain-English reason",
      "how": "Step-by-step instructions or tool to use",
      "priority": "IMMEDIATE | 24H | 72H | 7DAYS",
      "owner": "Who should do this (e.g. 'Sysadmin', 'SOC Analyst', 'CISO')"
    }}
  ],
  "detection_workflow": [
    {{
      "step": 1,
      "tool": "Tool name (e.g. Splunk, Suricata, Windows Event Log, EDR)",
      "query_or_rule": "Exact SIEM query, Sigma rule name, or log search string",
      "what_to_look_for": "Plain description of what the alert or log entry means",
      "false_positive_hint": "How to tell if this is a false alarm"
    }}
  ],
  "investigation_steps": [
    "Step 1: ...",
    "Step 2: ...",
    "Step 3: ..."
  ],
  "escalation_criteria": "When should the SOC L1 analyst escalate to L2 or the incident response team? List specific conditions.",
  "iocs_to_hunt": [
    {{
      "type": "IP | Domain | Hash | URL",
      "value": "indicator value or description",
      "context": "What this IOC means"
    }}
  ],
  "mitre_attack_mapping": [
    {{
      "technique_id": "T1190",
      "technique_name": "Exploit Public-Facing Application",
      "tactic": "Initial Access",
      "relevance": "Why this technique applies here"
    }}
  ],
  "priority_actions": [
    "Action 1 — owner — deadline",
    "Action 2 — owner — deadline",
    "Action 3 — owner — deadline",
    "Action 4 — owner — deadline",
    "Action 5 — owner — deadline"
  ],
  "evidence_used": [
    {{
      "type": "alert | kev_vulnerability | vulnerability | ioc",
      "title": "Evidence title or CVE ID",
      "why_relevant": "One sentence"
    }}
  ],
  "references": [
    "https://nvd.nist.gov/vuln/detail/CVE-XXXX-XXXX",
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
  ],
  "confidence": 75
}}"""

        response = await self._query_llm(prompt, max_tokens=1400)

        if not response:
            return self._fallback_strategy(material, focus)

        parsed = self._parse_json_response(response)
        if parsed is not None:
            parsed["llm_processed"] = True
            parsed["raw_response"] = response
            return parsed

        # LLM responded but JSON parsing failed — still usable as a text report
        return {
            "strategy_title": f"Threat Intelligence Strategy — {focus.title()}",
            "threat_level": "MEDIUM",
            "objective": f"Understand and respond to: {focus}",
            "executive_summary": response.strip(),
            "what_is_happening": "",
            "who_is_affected": "",
            "mitigation_plan": [],
            "detection_workflow": [],
            "investigation_steps": [],
            "escalation_criteria": "Escalate to L2 if systems are actively compromised or data exfiltration is suspected.",
            "iocs_to_hunt": [],
            "mitre_attack_mapping": [],
            "priority_actions": [],
            "evidence_used": [],
            "references": [],
            "confidence": 40,
            "llm_processed": True,
            "raw_response": response,
        }

    def _fallback_strategy(self, material: str, focus: str) -> Dict[str, Any]:
        """Static fallback when the LLM is unavailable."""
        return {
            "strategy_title": f"Threat Strategy — {focus.title()}",
            "threat_level": "MEDIUM",
            "objective": "Review available threat intelligence and take appropriate defensive action.",
            "executive_summary": (
                "The LLM service is currently unavailable. "
                "Review the retrieved evidence manually and follow the standard incident response procedure. "
                "Escalate to a senior analyst if active exploitation is suspected."
            ),
            "what_is_happening": material or "No material provided.",
            "who_is_affected": "Review affected systems in the evidence section.",
            "mitigation_plan": [
                {
                    "step": 1,
                    "action": "Apply all pending security patches for affected systems",
                    "why": "Patches close the attack vector",
                    "how": "Check vendor advisory for patch KB numbers or package versions",
                    "priority": "24H",
                    "owner": "Sysadmin",
                },
                {
                    "step": 2,
                    "action": "Block known malicious IPs and domains at the firewall",
                    "why": "Prevents attacker communication",
                    "how": "Add IOCs to firewall block list and DNS sinkhole",
                    "priority": "IMMEDIATE",
                    "owner": "SOC Analyst",
                },
            ],
            "detection_workflow": [
                {
                    "step": 1,
                    "tool": "SIEM",
                    "query_or_rule": "Search for failed authentication attempts and unusual outbound connections",
                    "what_to_look_for": "Multiple failed logins or connections to unknown external IPs",
                    "false_positive_hint": "Verify with the asset owner before escalating",
                }
            ],
            "investigation_steps": [
                "Step 1: Identify all assets running the affected software version",
                "Step 2: Check firewall and proxy logs for connections to known IOCs",
                "Step 3: Review authentication logs for anomalous activity",
                "Step 4: Confirm patch status on all affected systems",
            ],
            "escalation_criteria": (
                "Escalate immediately if: (1) active exploitation is detected, "
                "(2) data exfiltration is suspected, (3) critical infrastructure is affected."
            ),
            "iocs_to_hunt": [],
            "mitre_attack_mapping": [],
            "priority_actions": [
                "Patch all affected systems — Sysadmin — 24H",
                "Block known IOCs at the perimeter — SOC Analyst — IMMEDIATE",
                "Scan environment for vulnerable versions — Sysadmin — 24H",
                "Review logs for signs of exploitation — SOC Analyst — IMMEDIATE",
                "Brief management on risk level — CISO — 48H",
            ],
            "evidence_used": [],
            "references": [
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "https://nvd.nist.gov",
            ],
            "confidence": 0,
            "llm_processed": False,
            "raw_response": None,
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

    def _parse_json_response(self, response: str) -> Optional[Dict[str, Any]]:
        """Parse a JSON response from the LLM, tolerating fenced or wrapped output."""
        candidates = [response.strip()]

        fenced_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", response, flags=re.DOTALL | re.IGNORECASE)
        if fenced_match:
            candidates.insert(0, fenced_match.group(1).strip())

        object_match = re.search(r"\{.*\}", response, flags=re.DOTALL)
        if object_match:
            candidates.append(object_match.group(0).strip())

        for candidate in candidates:
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue

        return None
