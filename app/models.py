"""Shared Pydantic domain models for vulnerabilities, news, and agent outputs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class VulnerabilityAlert(BaseModel):
    """Normalized CVE / CISA KEV vulnerability record."""

    cve_id: str
    title: str
    vendor_product: str = ""
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "UNKNOWN"
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    is_kev: bool = False
    description: str
    remediation: str = ""
    source_url: str = ""
    published_at: str = ""


class NewsArticle(BaseModel):
    """Normalized cybersecurity news item from RSS or Telegram channels."""

    item_id: str
    source_name: str
    title: str
    summary: str
    url: str = ""
    published_at: str = ""
    raw_text: str = ""


class PublishedPost(BaseModel):
    """AI-edited post ready for Telegram publication."""

    item_id: str
    category: Literal["cve", "news", "tg_channel"]
    persian_caption: str
    image_prompt: str = ""
    source_url: str = ""
