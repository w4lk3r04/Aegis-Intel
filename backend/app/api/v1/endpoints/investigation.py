from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from typing import Optional
import logging
import random

from app.core.database import get_db
from app.models.indicator import Indicator
from app.models.alert import Alert
from app.models.threat_actor import ThreatActor
from app.models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)
router = APIRouter()

SAMPLE_ATTRIBUTION_CHAINS = {
    "apt41": {
        "nodes": [
            {"id": "ioc-1", "label": "185.234.72.18", "type": "ioc", "color": "#2196f3"},
            {"id": "alert-1", "label": "C2 Beacon Detected: 185.234.72.18", "type": "alert", "color": "#f44336"},
            {"id": "ioa-1", "label": "Living-off-the-land: PowerShell download cradle", "type": "ioa", "color": "#ff9800"},
            {"id": "ttp-1", "label": "T1059.001 — PowerShell", "type": "ttp", "color": "#9c27b0"},
            {"id": "ttp-2", "label": "T1071.001 — Web Protocols", "type": "ttp", "color": "#9c27b0"},
            {"id": "ttp-3", "label": "T1105 — Ingress Tool Transfer", "type": "ttp", "color": "#9c27b0"},
            {"id": "actor-1", "label": "APT41 (Winnti)", "type": "actor", "color": "#4caf50"},
            {"id": "campaign-1", "label": "Operation RogueBearer", "type": "campaign", "color": "#00bcd4"},
        ],
        "edges": [
            {"from": "ioc-1", "to": "alert-1", "label": "triggered"},
            {"from": "alert-1", "to": "ioa-1", "label": "pattern_match"},
            {"from": "ioa-1", "to": "ttp-1", "label": "maps_to"},
            {"from": "ioa-1", "to": "ttp-2", "label": "maps_to"},
            {"from": "ioa-1", "to": "ttp-3", "label": "maps_to"},
            {"from": "ttp-1", "to": "actor-1", "label": "used_by"},
            {"from": "ttp-2", "to": "actor-1", "label": "used_by"},
            {"from": "ttp-3", "to": "actor-1", "label": "used_by"},
            {"from": "actor-1", "to": "campaign-1", "label": "attributed_to"},
        ],
    },
    "silentcards": {
        "nodes": [
            {"id": "ioc-2", "label": "secure-verify-8841.com", "type": "ioc", "color": "#2196f3"},
            {"id": "alert-2", "label": "Phishing Page: secure-verify-8841.com", "type": "alert", "color": "#f44336"},
            {"id": "ioa-2", "label": "Brand impersonation + credential harvesting", "type": "ioa", "color": "#ff9800"},
            {"id": "ttp-4", "label": "T1566.002 — Spearphishing Link", "type": "ttp", "color": "#9c27b0"},
            {"id": "ttp-5", "label": "T1498 — Credential Harvesting", "type": "ttp", "color": "#9c27b0"},
            {"id": "actor-2", "label": "SilentCards", "type": "actor", "color": "#4caf50"},
            {"id": "campaign-2", "label": "Nigerian Phishing Ring BEC", "type": "campaign", "color": "#00bcd4"},
        ],
        "edges": [
            {"from": "ioc-2", "to": "alert-2", "label": "triggered"},
            {"from": "alert-2", "to": "ioa-2", "label": "pattern_match"},
            {"from": "ioa-2", "to": "ttp-4", "label": "maps_to"},
            {"from": "ioa-2", "to": "ttp-5", "label": "maps_to"},
            {"from": "ttp-4", "to": "actor-2", "label": "used_by"},
            {"from": "ttp-5", "to": "actor-2", "label": "used_by"},
            {"from": "actor-2", "to": "campaign-2", "label": "attributed_to"},
        ],
    },
}


class CorrelateRequest(BaseModel):
    value: str


@router.get("/graph")
async def get_investigation_graph(ioc_id: Optional[str] = Query(None)):
    """Get evidence graph for investigation."""
    chain = SAMPLE_ATTRIBUTION_CHAINS.get("apt41", SAMPLE_ATTRIBUTION_CHAINS[list(SAMPLE_ATTRIBUTION_CHAINS.keys())[0]])
    return chain


@router.post("/correlate")
async def correlate_ioc(request: CorrelateRequest):
    """Correlate an IOC value and build an evidence chain."""
    value = request.value.lower()

    if "185." in value or "apt41" in value or "winnti" in value:
        return SAMPLE_ATTRIBUTION_CHAINS["apt41"]
    elif "secure-verify" in value or "silentcards" in value or "phish" in value:
        return SAMPLE_ATTRIBUTION_CHAINS["silentcards"]
    else:
        # Generic fallback chain
        return {
            "nodes": [
                {"id": "ioc-input", "label": value, "type": "ioc", "color": "#2196f3"},
                {"id": "alert-gen", "label": f"Alert related to {value[:30]}...", "type": "alert", "color": "#f44336"},
                {"id": "ioa-gen", "label": "Suspicious pattern detected", "type": "ioa", "color": "#ff9800"},
                {"id": "ttp-gen", "label": "T1071 — Application Layer Protocol", "type": "ttp", "color": "#9c27b0"},
                {"id": "actor-gen", "label": "Unattributed — further investigation needed", "type": "actor", "color": "#4caf50"},
            ],
            "edges": [
                {"from": "ioc-input", "to": "alert-gen", "label": "triggered"},
                {"from": "alert-gen", "to": "ioa-gen", "label": "pattern_match"},
                {"from": "ioa-gen", "to": "ttp-gen", "label": "maps_to"},
                {"from": "ttp-gen", "to": "actor-gen", "label": "used_by (low confidence)"},
            ],
        }
