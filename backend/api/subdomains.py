"""
ReconXploit API — Subdomains router

Endpoints:
  GET  /api/v1/subdomains                      List subdomains (filterable)
  GET  /api/v1/subdomains/target/{domain}      All subdomains for a target
  GET  /api/v1/subdomains/target/{domain}/live  Only live subdomains
"""

import logging
from typing import List, Optional
from datetime import datetime

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from backend.models.database import get_db_context
from backend.models.models import Subdomain, LiveHost, Scan, Target

logger = logging.getLogger(__name__)
router = APIRouter()


# ─────────────────────────────────────────────
# Schemas
# ─────────────────────────────────────────────

class SubdomainOut(BaseModel):
    id: str
    subdomain: str
    source: Optional[str]
    ip_address: Optional[str]
    is_active: Optional[bool]
    discovered_at: Optional[datetime]

    class Config:
        from_attributes = True


class LiveHostOut(BaseModel):
    id: str
    url: str
    status_code: Optional[int]
    title: Optional[str]
    server: Optional[str]
    waf: Optional[str]
    cdn: Optional[str]
    ip_address: Optional[str]
    content_length: Optional[int]
    probed_at: Optional[datetime]

    class Config:
        from_attributes = True


# ─────────────────────────────────────────────
# Endpoints
# ─────────────────────────────────────────────

@router.get("", response_model=List[SubdomainOut], summary="List all subdomains")
def list_subdomains(
    domain: Optional[str] = Query(None, description="Filter by target domain"),
    source: Optional[str] = Query(None, description="Filter by discovery source"),
    limit:  int           = Query(200, ge=1, le=1000),
    offset: int           = Query(0, ge=0),
):
    with get_db_context() as db:
        q = db.query(Subdomain)
        if domain:
            target = db.query(Target).filter(Target.domain == domain).first()
            if target:
                q = q.filter(Subdomain.target_id == target.id)
            else:
                return []
        if source:
            q = q.filter(Subdomain.source == source)
        subs = q.order_by(Subdomain.first_seen.desc()).offset(offset).limit(limit).all()
        return [_sub_out(s) for s in subs]


@router.get("/target/{domain}", response_model=List[SubdomainOut], summary="Subdomains for a target")
def subdomains_for_target(
    domain: str,
    limit:  int = Query(500, ge=1, le=5000),
):
    with get_db_context() as db:
        target = db.query(Target).filter(Target.domain == domain).first()
        if not target:
            raise HTTPException(404, f"Target '{domain}' not found")
        subs = db.query(Subdomain)\
                 .filter(Subdomain.target_id == target.id)\
                 .order_by(Subdomain.first_seen.desc())\
                 .limit(limit).all()
        return [_sub_out(s) for s in subs]


@router.get("/target/{domain}/live", response_model=List[LiveHostOut], summary="Live hosts for a target")
def live_hosts_for_target(
    domain:      str,
    status_code: Optional[int] = Query(None, description="Filter by HTTP status code"),
    limit:       int           = Query(200, ge=1, le=1000),
):
    """Return all live hosts (HTTP-responding) discovered for this target."""
    with get_db_context() as db:
        target = db.query(Target).filter(Target.domain == domain).first()
        if not target:
            raise HTTPException(404, f"Target '{domain}' not found")
        # live_hosts has no target_id column; scope through the scan.
        q = db.query(LiveHost).join(Scan, LiveHost.scan_id == Scan.id)\
              .filter(Scan.target_id == target.id)
        if status_code:
            q = q.filter(LiveHost.status_code == status_code)
        hosts = q.order_by(LiveHost.first_seen.desc()).limit(limit).all()
        return [_host_out(h) for h in hosts]


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _sub_out(s: Subdomain) -> SubdomainOut:
    return SubdomainOut(
        id            = s.id,
        subdomain     = s.subdomain,
        source        = s.source,
        ip_address    = s.ip_address,
        is_active     = s.is_active,
        discovered_at = s.first_seen,
    )


def _host_out(h: LiveHost) -> LiveHostOut:
    return LiveHostOut(
        id             = h.id,
        url            = h.url,
        status_code    = h.status_code,
        title          = h.title,
        server         = h.server_header,
        waf            = h.waf_detected,
        cdn            = h.cdn_detected,
        ip_address     = None,  # the live_hosts table does not store the resolved IP
        content_length = h.content_length,
        probed_at      = h.last_seen,
    )
