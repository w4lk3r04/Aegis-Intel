"""
Markdown Report Builder

Phase 5 — Structured Outputs (QUICKSTART.md):
  Converts the structured strategy dict into a human-readable Markdown document
  calibrated for SOC L1 analysts. Output is also saved to disk for audit.
"""
from typing import Dict, Any
from datetime import datetime
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

REPORTS_DIR = Path("/app/logs/strategy_reports")

THREAT_LEVEL_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}

PRIORITY_EMOJI = {
    "IMMEDIATE": "🚨",
    "24H":       "⚡",
    "72H":       "⏰",
    "7DAYS":     "📅",
}


class MarkdownReportBuilder:
    """
    Converts a strategy dict (from LLMAnalyzer.generate_strategy) into a
    comprehensive Markdown report suitable for SOC L1 analysts.
    """

    def build(self, strategy: Dict[str, Any], material: str = "", focus: str = "") -> str:
        """
        Build a complete Markdown report from a strategy dict.

        Returns the Markdown string and saves the file to disk.
        """
        now = datetime.utcnow()
        timestamp = now.strftime("%Y-%m-%d %H:%M UTC")
        threat_level = strategy.get("threat_level", "MEDIUM").upper()
        emoji = THREAT_LEVEL_EMOJI.get(threat_level, "⚪")

        sections = []

        # ── Title block ──────────────────────────────────────────────────────
        sections.append(
            f"# {emoji} {strategy.get('strategy_title', 'Threat Intelligence Report')}\n"
            f"\n"
            f"| Field | Value |\n"
            f"|-------|-------|\n"
            f"| **Generated** | {timestamp} |\n"
            f"| **Threat Level** | {emoji} {threat_level} |\n"
            f"| **Focus** | {focus or strategy.get('objective', '')} |\n"
            f"| **Confidence** | {strategy.get('confidence', 0)}% |\n"
            f"| **LLM Processed** | {'Yes' if strategy.get('llm_processed') else 'No (fallback used)'} |\n"
        )

        # ── Objective ────────────────────────────────────────────────────────
        if strategy.get("objective"):
            sections.append(
                f"## 🎯 Objective\n\n"
                f"{strategy['objective']}\n"
            )

        # ── Executive Summary ────────────────────────────────────────────────
        if strategy.get("executive_summary"):
            sections.append(
                f"## 📋 Executive Summary\n\n"
                f"> {strategy['executive_summary']}\n"
            )

        # ── What Is Happening ────────────────────────────────────────────────
        if strategy.get("what_is_happening"):
            sections.append(
                f"## 🔍 What Is Happening\n\n"
                f"{strategy['what_is_happening']}\n"
            )

        # ── Who Is Affected ──────────────────────────────────────────────────
        if strategy.get("who_is_affected"):
            sections.append(
                f"## 🏢 Who Is Affected\n\n"
                f"{strategy['who_is_affected']}\n"
            )

        # ── Priority Actions ─────────────────────────────────────────────────
        priority_actions = strategy.get("priority_actions", [])
        if priority_actions:
            lines = ["## ⚡ Priority Actions\n"]
            lines.append("These are the most important things to do right now, in order:\n")
            for i, action in enumerate(priority_actions, 1):
                lines.append(f"{i}. {action}")
            sections.append("\n".join(lines) + "\n")

        # ── Mitigation Plan ──────────────────────────────────────────────────
        mitigation = strategy.get("mitigation_plan", [])
        if mitigation:
            lines = ["## 🛡️ Mitigation Plan\n"]
            lines.append(
                "Follow these steps to reduce or eliminate the risk. "
                "Each step includes **who** should do it and **when**.\n"
            )
            for item in mitigation:
                if isinstance(item, dict):
                    priority = item.get("priority", "")
                    p_emoji = PRIORITY_EMOJI.get(priority, "")
                    lines.append(
                        f"### Step {item.get('step', '?')}: {item.get('action', '')}\n"
                        f"\n"
                        f"- **Why:** {item.get('why', '')}\n"
                        f"- **How:** {item.get('how', '')}\n"
                        f"- **Priority:** {p_emoji} {priority}\n"
                        f"- **Owner:** {item.get('owner', 'SOC Analyst')}\n"
                    )
                else:
                    lines.append(f"- {item}")
            sections.append("\n".join(lines))

        # ── Detection Workflow ───────────────────────────────────────────────
        detection = strategy.get("detection_workflow", [])
        if detection:
            lines = ["## 🔎 Detection Workflow\n"]
            lines.append(
                "Use these steps to search your environment for signs of this threat. "
                "Each step tells you which tool to use and exactly what to search for.\n"
            )
            for item in detection:
                if isinstance(item, dict):
                    lines.append(
                        f"### Step {item.get('step', '?')}: {item.get('tool', 'SIEM')}\n"
                        f"\n"
                        f"**Search query / rule:**\n"
                        f"```\n{item.get('query_or_rule', 'No query provided')}\n```\n"
                        f"\n"
                        f"**What to look for:** {item.get('what_to_look_for', '')}\n"
                        f"\n"
                        f"**False positive hint:** {item.get('false_positive_hint', 'Verify with asset owner before escalating.')}\n"
                    )
                else:
                    lines.append(f"- {item}")
            sections.append("\n".join(lines))

        # ── Investigation Steps ──────────────────────────────────────────────
        inv_steps = strategy.get("investigation_steps", [])
        if inv_steps:
            lines = ["## 🧩 Investigation Steps\n"]
            lines.append("Follow this checklist when investigating a potential incident:\n")
            for step in inv_steps:
                lines.append(f"- [ ] {step}")
            sections.append("\n".join(lines) + "\n")

        # ── Escalation Criteria ──────────────────────────────────────────────
        if strategy.get("escalation_criteria"):
            sections.append(
                f"## 🚨 When to Escalate to L2 / Incident Response\n\n"
                f"> {strategy['escalation_criteria']}\n"
            )

        # ── IOCs to Hunt ─────────────────────────────────────────────────────
        iocs = strategy.get("iocs_to_hunt", [])
        if iocs:
            lines = [
                "## 🎯 Indicators of Compromise (IOCs) to Hunt\n",
                "Search for these in your firewall logs, proxy logs, EDR, and SIEM:\n",
                "| Type | Value | Context |",
                "|------|-------|---------|",
            ]
            for ioc in iocs:
                if isinstance(ioc, dict):
                    lines.append(
                        f"| {ioc.get('type', '')} "
                        f"| `{ioc.get('value', '')}` "
                        f"| {ioc.get('context', '')} |"
                    )
            sections.append("\n".join(lines) + "\n")

        # ── MITRE ATT&CK Mapping ─────────────────────────────────────────────
        mitre = strategy.get("mitre_attack_mapping", [])
        if mitre:
            lines = [
                "## 🗺️ MITRE ATT&CK Mapping\n",
                "| Technique ID | Name | Tactic | Relevance |",
                "|-------------|------|--------|-----------|",
            ]
            for t in mitre:
                if isinstance(t, dict):
                    url = f"https://attack.mitre.org/techniques/{t.get('technique_id', '').replace('.', '/')}/"
                    lines.append(
                        f"| [{t.get('technique_id', '')}]({url}) "
                        f"| {t.get('technique_name', '')} "
                        f"| {t.get('tactic', '')} "
                        f"| {t.get('relevance', '')} |"
                    )
            sections.append("\n".join(lines) + "\n")

        # ── Evidence Used ────────────────────────────────────────────────────
        evidence = strategy.get("evidence_used", [])
        if evidence:
            lines = [
                "## 📚 Supporting Evidence\n",
                "The following intelligence from the Aegis Intel database informed this report:\n",
                "| Type | Title / ID | Why Relevant |",
                "|------|-----------|--------------|",
            ]
            for e in evidence:
                if isinstance(e, dict):
                    lines.append(
                        f"| {e.get('type', '')} "
                        f"| {e.get('title', '')} "
                        f"| {e.get('why_relevant', '')} |"
                    )
            sections.append("\n".join(lines) + "\n")

        # ── References ───────────────────────────────────────────────────────
        refs = strategy.get("references", [])
        if refs:
            lines = ["## 🔗 References\n"]
            for ref in refs:
                lines.append(f"- {ref}")
            sections.append("\n".join(lines) + "\n")

        # ── Submitted Material ───────────────────────────────────────────────
        if material and material.strip():
            sections.append(
                f"## 📥 Submitted Material\n\n"
                f"```\n{material.strip()[:1000]}\n```\n"
            )

        # ── Footer ───────────────────────────────────────────────────────────
        sections.append(
            f"---\n"
            f"*Generated by Aegis Intel · {timestamp} · "
            f"AI model: {self._model_label(strategy)}*\n"
        )

        report_md = "\n\n".join(sections)

        # Save to disk for audit
        self._save_to_disk(report_md, strategy.get("strategy_title", "strategy"))

        return report_md

    def _model_label(self, strategy: Dict) -> str:
        try:
            from app.core.config import settings
            return settings.OLLAMA_MODEL
        except Exception:
            return "Local LLM"

    def _save_to_disk(self, content: str, title: str):
        """Write the report to /app/logs/strategy_reports/ for audit."""
        try:
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            safe_title = "".join(c if c.isalnum() or c in " -_" else "_" for c in title)[:50]
            timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
            filepath = REPORTS_DIR / f"{timestamp}_{safe_title}.md"
            filepath.write_text(content, encoding="utf-8")
            logger.info("Strategy report saved: %s", filepath)
        except Exception as exc:
            logger.warning("Could not save strategy report to disk: %s", exc)
