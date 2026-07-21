"""
API v1 router
"""
from fastapi import APIRouter

from app.api.v1.endpoints import (
    auth,
    feeds,
    indicators,
    vulnerabilities,
    alerts,
    threat_actors,
    campaigns,
    reports,
    dashboard,
    geo,
    zeroday,
    scam_networks,
    defacements,
    investigation,
)

api_router = APIRouter()

# Include endpoint routers
api_router.include_router(auth.router, prefix="/auth", tags=["authentication"])
api_router.include_router(feeds.router, prefix="/feeds", tags=["feeds"])
api_router.include_router(indicators.router, prefix="/indicators", tags=["indicators"])
api_router.include_router(vulnerabilities.router, prefix="/vulnerabilities", tags=["vulnerabilities"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["alerts"])
api_router.include_router(threat_actors.router, prefix="/threat-actors", tags=["threat-actors"])
api_router.include_router(campaigns.router, prefix="/campaigns", tags=["campaigns"])
api_router.include_router(reports.router, prefix="/reports", tags=["reports"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["dashboard"])
api_router.include_router(geo.router, prefix="/geo", tags=["geo-intelligence"])
api_router.include_router(zeroday.router, prefix="/zerodays", tags=["zero-day"])
api_router.include_router(scam_networks.router, prefix="/scam-networks", tags=["scam-networks"])
api_router.include_router(defacements.router, prefix="/defacements", tags=["defacements"])
api_router.include_router(investigation.router, prefix="/investigation", tags=["investigation"])
