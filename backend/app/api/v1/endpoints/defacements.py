from fastapi import APIRouter, Query
from typing import Optional
import logging
import random
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)
router = APIRouter()

SAMPLE_DEFACEMENTS = [
    {"id": "def-001", "url": "https://example-gov.go.ke", "attacker_handle": "H4x0r1337", "country_code": "KE", "timestamp": (datetime.utcnow() - timedelta(hours=3)).isoformat(), "is_seizure": False, "target_industry": "Government", "attributed_actor": "Muddled Libra", "mirror_url": None},
    {"id": "def-002", "url": "https://university-edu.ng", "attacker_handle": "CyberGhost", "country_code": "NG", "timestamp": (datetime.utcnow() - timedelta(hours=8)).isoformat(), "is_seizure": False, "target_industry": "Education", "attributed_actor": None, "mirror_url": None},
    {"id": "def-003", "url": "https://seized-by-fbi.gov/operation-endgame", "attacker_handle": None, "country_code": "DE", "timestamp": (datetime.utcnow() - timedelta(days=2)).isoformat(), "is_seizure": True, "operation_name": "Operation Endgame", "target_industry": "Cybercrime", "attributed_actor": None, "mirror_url": None},
    {"id": "def-004", "url": "https://cryptomarketplace.ru", "attacker_handle": None, "country_code": "RU", "timestamp": (datetime.utcnow() - timedelta(days=5)).isoformat(), "is_seizure": True, "operation_name": "Operation Disabled", "target_industry": "Dark Web Market", "attributed_actor": None, "mirror_url": None},
    {"id": "def-005", "url": "https://hosting-provider.ng", "attacker_handle": "SilentRoot", "country_code": "NG", "timestamp": (datetime.utcnow() - timedelta(hours=12)).isoformat(), "is_seizure": False, "target_industry": "Hosting", "attributed_actor": "SilentCards", "mirror_url": None},
    {"id": "def-006", "url": "https://bank-secure.co.za", "attacker_handle": "PhisherMan", "country_code": "ZA", "timestamp": (datetime.utcnow() - timedelta(hours=24)).isoformat(), "is_seizure": False, "target_industry": "Finance", "attributed_actor": None, "mirror_url": None},
    {"id": "def-007", "url": "https://darkmarket-hydra.onion (seized)", "attacker_handle": None, "country_code": "DE", "timestamp": (datetime.utcnow() - timedelta(days=14)).isoformat(), "is_seizure": True, "operation_name": "Operation Trojan Shield", "target_industry": "Dark Web Market", "attributed_actor": None, "mirror_url": None},
    {"id": "def-008", "url": "https://news-site.rw", "attacker_handle": "KigaliDefacer", "country_code": "RW", "timestamp": (datetime.utcnow() - timedelta(hours=6)).isoformat(), "is_seizure": False, "target_industry": "Media", "attributed_actor": None, "mirror_url": None},
]


@router.get("")
async def list_defacements(
    country: Optional[str] = Query(None),
    type_filter: Optional[str] = Query(None, alias="type"),
):
    """List defacement and seizure incidents."""
    items = SAMPLE_DEFACEMENTS
    if country:
        items = [d for d in items if d["country_code"] == country]
    if type_filter == "seizure":
        items = [d for d in items if d["is_seizure"]]
    elif type_filter == "defacement":
        items = [d for d in items if not d["is_seizure"]]
    return {"total": len(items), "defacements": items}


@router.get("/by-country")
async def get_defacements_by_country():
    """Get defacement counts grouped by country."""
    counts: dict[str, int] = {}
    for d in SAMPLE_DEFACEMENTS:
        cc = d["country_code"]
        counts[cc] = counts.get(cc, 0) + 1
    return {
        "countries": [{"code": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)]
    }
