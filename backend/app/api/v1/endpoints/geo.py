from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import Optional
import logging
import random
import math
from datetime import datetime, timedelta

from app.core.database import get_db
from app.models.threat_actor import ThreatActor
from app.models.indicator import Indicator
from app.models.alert import Alert
from app.models.vulnerability import Vulnerability
from app.core.config import settings

logger = logging.getLogger(__name__)
router = APIRouter()

PREGENERATED_THREATS: list | None = None
PREGENERATED_FEED: list | None = None
PREGENERATED_ARCS: list | None = None

COUNTRY_COORDS = {
    "US": [37.09, -95.71], "CN": [35.86, 104.19], "RU": [61.52, 105.32],
    "KP": [40.34, 127.51], "IR": [32.43, 53.69], "NG": [9.08, 8.68],
    "KE": [-0.02, 37.91], "RW": [-1.94, 29.87], "ZA": [-30.56, 22.94],
    "UA": [48.38, 31.17], "DE": [51.17, 10.45], "GB": [55.38, -3.44],
    "IN": [20.59, 78.96], "BR": [-14.24, -51.93], "IL": [31.05, 34.85],
    "FR": [46.60, 1.89], "VN": [14.05, 108.28], "RO": [45.94, 24.97],
    "NL": [52.13, 5.29], "HK": [22.32, 114.17],
}

def _random_point_near(country_code: str, spread: float = 5.0) -> tuple[float, float]:
    base = COUNTRY_COORDS.get(country_code, [0, 0])
    lat = base[0] + random.uniform(-spread, spread)
    lng = base[1] + random.uniform(-spread, spread)
    return round(lat, 4), round(lng, 4)

ACTOR_SAMPLES = [
    {"name": "APT41 (Winnti)", "country": "CN", "motivation": "cyber espionage, financial"},
    {"name": "APT29 (Cozy Bear)", "country": "RU", "motivation": "cyber espionage"},
    {"name": "APT38 (Lazarus)", "country": "KP", "motivation": "financial sabotage"},
    {"name": "Cobalt Dickens", "country": "IR", "motivation": "ransomware, sabotage"},
    {"name": "Mustard Tempest", "country": "RU", "motivation": "ransomware"},
    {"name": "Silent Librarian", "country": "IR", "motivation": "cyber espionage"},
    {"name": "Scattered Spider", "country": "US", "motivation": "social engineering, ransomware"},
    {"name": "FIN7 (Carbanak)", "country": "RU", "motivation": "financial fraud"},
    {"name": "GOLD SOUTHFIELD", "country": "NG", "motivation": "BEC, romance scams"},
    {"name": "SilentCards", "country": "NG", "motivation": "credit card fraud"},
    {"name": "Muddled Libra", "country": "NG", "motivation": "business email compromise"},
    {"name": "APT-C-36 (Blind Eagle)", "country": "CO", "motivation": "espionage, financial"},
]

def _build_threats():
    global PREGENERATED_THREATS, PREGENERATED_FEED, PREGENERATED_ARCS
    if PREGENERATED_THREATS is not None:
        return

    threats = []
    feed = []
    arcs = []

    for actor in ACTOR_SAMPLES:
        lat, lng = COUNTRY_COORDS.get(actor["country"], [0, 0])
        threats.append({
            "id": f"actor-{actor['country'].lower()}",
            "lat": lat + random.uniform(-2, 2),
            "lng": lng + random.uniform(-2, 2),
            "type": "actor",
            "label": actor["name"],
            "severity": "high",
            "size": 0.6 + random.random() * 0.4,
            "color": "#2196f3",
            "tooltip": f"{actor['name']} — {actor['motivation']}",
        })
        feed.append({
            "id": f"feed-actor-{actor['country'].lower()}",
            "type": "alert",
            "title": f"Activity detected: {actor['name']}",
            "timestamp": (datetime.utcnow() - timedelta(hours=random.randint(1, 72))).strftime("%H:%M UTC"),
            "severity": random.choice(["high", "critical"]),
            "region": actor["country"],
            "details": f"Motivation: {actor['motivation']}. Recent TTPs observed in the wild.",
        })

    cve_samples = ["CVE-2026-1234", "CVE-2026-5678", "CVE-2026-9012", "CVE-2025-4567", "CVE-2025-7890"]
    for i, cve in enumerate(cve_samples):
        country = random.choice(list(COUNTRY_COORDS.keys()))
        lat, lng = _random_point_near(country)
        threats.append({
            "id": f"zd-{i}",
            "lat": lat, "lng": lng,
            "type": "zeroday",
            "label": cve,
            "severity": "critical",
            "size": 0.5 + random.random() * 0.3,
            "color": "#f44336",
            "tooltip": f"{cve} — Active exploitation reported, no patch available",
        })
        feed.append({
            "id": f"feed-zd-{i}",
            "type": "zeroday",
            "title": f"Zero-day: {cve} exploited in the wild",
            "timestamp": (datetime.utcnow() - timedelta(hours=random.randint(1, 48))).strftime("%H:%M UTC"),
            "severity": "critical",
            "region": country,
            "details": f"No patch available. EPSS score > 0.9. Active exploitation confirmed.",
        })
        if i > 0:
            prev_lat, prev_lng = threats[-2]["lat"], threats[-2]["lng"]
            arcs.append({
                "startLat": prev_lat, "startLng": prev_lng,
                "endLat": lat, "endLng": lng,
                "color": "#f44336",
                "label": f"Correlated: {cve}",
            })

    scam_clusters = [("phishing-africa", "Nigeria", NG_logo?)..."Africa", "NG", 12), ("phishing-europe", "Netherlands", "NL", 8), ("phishing-asia", "Vietnam", "VN", 6)]
    for cluster_name, country, code, count in [("SilentCards Network", "Nigeria", "NG", 12), ("PhishEurope Ring", "Netherlands", "NL", 8), ("AsiaPhish Collective", "Vietnam", "VN", 6)]:
        lat, lng = _random_point_near(code, 3)
        threats.append({
            "id": f"scam-{code}",
            "lat": lat, "lng": lng,
            "type": "scam",
            "label": cluster_name,
            "severity": "medium",
            "size": 0.4 + count * 0.03,
            "color": "#ff9800",
            "tooltip": f"{count} scam domains · Hosting: {random.choice(['DigitalOcean', 'Hetzner', 'OVH', 'Contabo'])}",
        })
        feed.append({
            "id": f"feed-scam-{code}",
            "type": "scam",
            "title": f"Scam cluster detected: {cluster_name}",
            "timestamp": (datetime.utcnow() - timedelta(hours=random.randint(2, 24))).strftime("%H:%M UTC"),
            "severity": "medium",
            "region": country,
            "details": f"{count} domains sharing hosting provider. Cluster being monitored.",
        })

    seizure_ops = [("Operation Endgame", "DE"), ("Operation Disabled", "US"), ("Operation Trojan Shield", "AU")]
    for op_name, code in seizure_ops:
        lat, lng = _random_point_near(code, 8)
        threats.append({
            "id": f"seizure-{code}",
            "lat": lat, "lng": lng,
            "type": "seizure",
            "label": op_name,
            "severity": "high",
            "size": 0.7,
            "color": "#e91e63",
            "tooltip": f"Law enforcement operation — {random.choice(['12 domains', '8 servers', 'criminal infrastructure'])} seized",
        })
        feed.append({
            "id": f"feed-seizure-{code}",
            "type": "seizure",
            "title": f"Seizure: {op_name} — infrastructure taken down",
            "timestamp": (datetime.utcnow() - timedelta(hours=random.randint(4, 72))).strftime("%H:%M UTC"),
            "severity": "high",
            "region": code,
            "details": f"Coordinated international law enforcement action.",
        })

    PREGENERATED_THREATS = threats
    PREGENERATED_FEED = feed
    PREGENERATED_ARCS = arcs


@router.get("/threats")
async def get_geo_threats():
    _build_threats()
    return {"threats": PREGENERATED_THREATS, "arcs": PREGENERATED_ARCS, "feed": PREGENERATED_FEED}


@router.get("/search")
async def search_geo_threats(q: str = Query("", min_length=1)):
    _build_threats()
    query = q.lower()
    results = [
        t for t in (PREGENERATED_THREATS or [])
        if query in t["label"].lower() or query in (t.get("tooltip", "") or "").lower()
    ]
    return {
        "query": q,
        "results": [{"type": r["type"], "label": r["label"], "lat": r["lat"], "lng": r["lng"], "severity": r.get("severity"), "details": r.get("tooltip")} for r in results],
    }
