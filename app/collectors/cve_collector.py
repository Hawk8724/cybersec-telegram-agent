"""Async CISA KEV and NIST NVD API 2.0 vulnerability collectors."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.config import settings
from app.models import VulnerabilityAlert

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def parse_cisa_kev_payload(
    data: dict[str, Any],
    limit: int = 10,
    max_age_days: int = 30,
) -> list[VulnerabilityAlert]:
    """Normalize CISA KEV JSON payload into VulnerabilityAlert models (newest dateAdded first)."""
    vulns = data.get("vulnerabilities") or []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, max_age_days))).strftime("%Y-%m-%d")
    recent_pool = [
        item
        for item in vulns
        if (item.get("dateAdded") or "").strip() >= cutoff
    ]
    if not recent_pool:
        recent_pool = list(vulns)

    sorted_vulns = sorted(
        recent_pool,
        key=lambda x: (x.get("dateAdded") or ""),
        reverse=True,
    )
    recent = sorted_vulns[:limit] if limit > 0 else sorted_vulns
    alerts: list[VulnerabilityAlert] = []
    for item in recent:
        cve_id = (item.get("cveID") or "").strip()
        if not cve_id:
            continue
        vendor = (item.get("vendorProject") or "").strip()
        product = (item.get("product") or "").strip()
        vp = f"{vendor} {product}".strip()
        alerts.append(
            VulnerabilityAlert(
                cve_id=cve_id,
                title=(item.get("vulnerabilityName") or cve_id).strip(),
                vendor_product=vp,
                severity="CRITICAL",
                cvss_score=None,
                is_kev=True,
                description=(item.get("shortDescription") or "").strip(),
                remediation=(item.get("requiredAction") or "").strip(),
                source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                published_at=(item.get("dateAdded") or "").strip(),
            )
        )
    return alerts


def parse_nvd_payload(
    data: dict[str, Any],
    min_cvss: float | None = None,
) -> list[VulnerabilityAlert]:
    """Normalize NVD API 2.0 response, extracting CVSS v4.0 / v3.1 / v3.0."""
    threshold = settings.MIN_CVSS_SCORE if min_cvss is None else min_cvss
    min_year = datetime.now(timezone.utc).year - 1
    alerts: list[VulnerabilityAlert] = []

    for wrapper in data.get("vulnerabilities") or []:
        cve = wrapper.get("cve") or {}
        cve_id = (cve.get("id") or "").strip()
        if not cve_id:
            continue
        if threshold > 0 and cve_id.startswith("CVE-"):
            parts = cve_id.split("-")
            if len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) < min_year:
                continue

        metrics = cve.get("metrics") or {}
        score: float | None = None
        severity = "UNKNOWN"
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key) or []
            if entries:
                cvss_data = entries[0].get("cvssData") or {}
                raw_score = cvss_data.get("baseScore")
                if raw_score is not None:
                    score = float(raw_score)
                    sev = (cvss_data.get("baseSeverity") or "").upper()
                    severity = sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else _severity_from_score(score)
                    break

        if score is not None and score < threshold:
            continue
        if score is None and threshold > 0:
            continue

        descriptions = cve.get("descriptions") or []
        desc = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            descriptions[0].get("value", "") if descriptions else "",
        ).strip()

        refs = cve.get("references") or []
        ref_url = (refs[0].get("url") if refs else "") or f"https://nvd.nist.gov/vuln/detail/{cve_id}"

        alerts.append(
            VulnerabilityAlert(
                cve_id=cve_id,
                title=cve_id,
                severity=severity,  # type: ignore[arg-type]
                cvss_score=score,
                is_kev=False,
                description=desc,
                remediation="",
                source_url=ref_url,
                published_at=(cve.get("published") or "").strip(),
            )
        )
    return alerts


async def fetch_cisa_kev(limit: int = 10) -> list[VulnerabilityAlert]:
    """Fetch actively exploited vulnerabilities from CISA KEV."""
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(CISA_KEV_URL)
            resp.raise_for_status()
            return parse_cisa_kev_payload(resp.json(), limit=limit)
    except Exception:
        return []


async def fetch_nvd_cve_by_id(cve_id: str) -> VulnerabilityAlert | None:
    """Query NVD API 2.0 for a specific CVE ID (ignores min_cvss threshold)."""
    cleaned = (cve_id or "").strip().upper()
    if not cleaned:
        return None
    headers = {"apiKey": settings.NVD_API_KEY.strip()} if settings.NVD_API_KEY.strip() else {}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(NVD_API_BASE, headers=headers, params={"cveId": cleaned})
            resp.raise_for_status()
            items = parse_nvd_payload(resp.json(), min_cvss=0.0)
            return items[0] if items else None
    except Exception:
        return None


async def fetch_recent_high_nvd_cves(
    days: int = 3,
    min_cvss: float | None = None,
) -> list[VulnerabilityAlert]:
    """Fetch recent High/Critical CVEs from NVD API 2.0 within the last N days."""
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(days=max(1, min(days, 30)))
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    params = {
        "pubStartDate": start_dt.strftime(fmt),
        "pubEndDate": end_dt.strftime(fmt),
        "resultsPerPage": 40,
    }
    headers = {"apiKey": settings.NVD_API_KEY.strip()} if settings.NVD_API_KEY.strip() else {}
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(NVD_API_BASE, headers=headers, params=params)
            resp.raise_for_status()
            return parse_nvd_payload(resp.json(), min_cvss=min_cvss)
    except Exception:
        return []
