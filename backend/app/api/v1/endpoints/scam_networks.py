from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Optional
import logging
import random
from datetime import datetime, timedelta

from app.core.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter()

# Pre-generated sample scam network data for demo purposes
SAMPLE_NETWORKS = [
    {
        "id": "scam-001",
        "label": "SilentCards Network",
        "domain_count": 47,
        "hosting_provider": "DigitalOcean",
        "registrar": "Namecheap",
        "ssl_issuer": "Let's Encrypt",
        "first_seen": (datetime.utcnow() - timedelta(days=45)).isoformat(),
        "last_seen": datetime.utcnow().isoformat(),
        "severity": "critical",
        "attributed_actor": "SilentCards",
        "countries": ["NG", "US", "GB"],
        "common_ports": [443, 8080],
    },
    {
        "id": "scam-002",
        "label": "PhishEurope Ring",
        "domain_count": 23,
        "hosting_provider": "Hetzner",
        "registrar": "GoDaddy",
        "ssl_issuer": "Cloudflare",
        "first_seen": (datetime.utcnow() - timedelta(days=30)).isoformat(),
        "last_seen": (datetime.utcnow() - timedelta(days=2)).isoformat(),
        "severity": "high",
        "attributed_actor": None,
        "countries": ["NL", "DE", "FR"],
        "common_ports": [443, 80],
    },
    {
        "id": "scam-003",
        "label": "AsiaPhish Collective",
        "domain_count": 31,
        "hosting_provider": "Contabo",
        "registrar": "Porkbun",
        "ssl_issuer": "ZeroSSL",
        "first_seen": (datetime.utcnow() - timedelta(days=60)).isoformat(),
        "last_seen": (datetime.utcnow() - timedelta(days=1)).isoformat(),
        "severity": "high",
        "attributed_actor": None,
        "countries": ["VN", "HK", "SG"],
        "common_ports": [443, 8080, 8443],
    },
    {
        "id": "scam-004",
        "label": "Muddled Libra Phishing",
        "domain_count": 18,
        "hosting_provider": "OVH",
        "registrar": "NameSilo",
        "ssl_issuer": "Let's Encrypt",
        "first_seen": (datetime.utcnow() - timedelta(days=15)).isoformat(),
        "last_seen": datetime.utcnow().isoformat(),
        "severity": "high",
        "attributed_actor": "Muddled Libra",
        "countries": ["NG", "GB"],
        "common_ports": [443],
    },
    {
        "id": "scam-005",
        "label": "GOLD SOUTHFIELD Operation",
        "domain_count": 12,
        "hosting_provider": "DigitalOcean",
        "registrar": "Namecheap",
        "ssl_issuer": "Cloudflare",
        "first_seen": (datetime.utcnow() - timedelta(days=90)).isoformat(),
        "last_seen": (datetime.utcnow() - timedelta(days=5)).isoformat(),
        "severity": "medium",
        "attributed_actor": "GOLD SOUTHFIELD",
        "countries": ["NG", "US"],
        "common_ports": [443, 80],
    },
]


@router.get("")
async def list_scam_networks():
    """List all detected scam network clusters."""
    return {"networks": SAMPLE_NETWORKS, "total": len(SAMPLE_NETWORKS)}


@router.get("/{network_id}")
async def get_scam_network(network_id: str):
    """Get details of a specific scam network cluster."""
    for net in SAMPLE_NETWORKS:
        if net["id"] == network_id:
            return net
    return {"error": "not_found"}


@router.get("/{network_id}/graph")
async def get_scam_network_graph(network_id: str):
    """Get graph data for a scam network cluster (nodes + edges for visualization)."""
    net = None
    for n in SAMPLE_NETWORKS:
        if n["id"] == network_id:
            net = n
            break

    if not net:
        return {"error": "not_found"}

    nodes = [
        {"id": f"cluster-{net['id']}", "label": net['label'], "type": "cluster", "color": "#ff9800"},
    ]
    edges = []

    # Generate domain nodes
    for i in range(min(net['domain_count'], 10)):
        domain_id = f"domain-{net['id']}-{i}"
        domain = f"{random.choice(['secure', 'login', 'verify', 'account', 'support', 'bank', 'paypal'])}-{random.choice(['secure', 'auth', 'verify', 'online', 'access'])}-{random.randint(1000, 9999)}.com"
        nodes.append({"id": domain_id, "label": domain, "type": "domain", "color": "#2196f3"})
        edges.append({"from": f"cluster-{net['id']}", "to": domain_id, "label": "hosts"})

    # IP nodes
    for i in range(min(3, net['domain_count'] // 5 + 1)):
        ip_id = f"ip-{net['id']}-{i}"
        ip = f"{random.randint(10, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        nodes.append({"id": ip_id, "label": ip, "type": "ip", "color": "#4caf50"})
        edges.append({"from": f"domain-{net['id']}-{i}", "to": ip_id, "label": "resolves"})

    # Hosting node
    hosting_id = f"hosting-{net['id']}"
    nodes.append({"id": hosting_id, "label": net['hosting_provider'], "type": "hosting", "color": "#9c27b0"})
    edges.append({"from": f"cluster-{net['id']}", "to": hosting_id, "label": "hosted_by"})

    return {"nodes": nodes, "edges": edges}
