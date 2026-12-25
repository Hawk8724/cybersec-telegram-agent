"""Tests for Phase 2: AI Editor formatting/escaping and Visual Engine (Pillow + Pollinations)."""

from __future__ import annotations

import asyncio
import io

import httpx
import pytest
from PIL import Image

from app.ai_editor import edit_news_post, edit_vulnerability_post
from app.models import NewsArticle, VulnerabilityAlert
from app.visual_engine import _shape_text, create_cve_alert_card, create_news_card_fallback, generate_news_image


def test_edit_vulnerability_post_escapes_html_and_respects_caption_limit() -> None:
    alert = VulnerabilityAlert(
        cve_id="CVE-2026-9999",
        title="Remote Code Execution",
        vendor_product="Acme <Web> & Proxy",
        severity="CRITICAL",
        cvss_score=9.8,
        is_kev=True,
        description="Input <script> & payload triggers RCE.",
        remediation="Upgrade to version >= 4.2.1 immediately.",
        source_url="https://nvd.nist.gov/vuln/detail/CVE-2026-9999",
    )
    post = asyncio.run(edit_vulnerability_post(alert))
    assert post.category == "cve"
    assert len(post.persian_caption) <= 1024
    assert "&lt;script&gt;" in post.persian_caption
    assert "CVE-2026-9999" in post.persian_caption
    assert "CISA KEV" in post.persian_caption


def test_edit_news_post_formats_persian_caption_and_prompt() -> None:
    article = NewsArticle(
        item_id="rss:abc123",
        source_name="The Hacker News",
        title="New Ransomware Targets Linux <Servers>",
        summary="Attackers exploit misconfigured SSH & Docker daemons.",
        url="https://thehackernews.com/2026/12/linux-ransomware.html",
    )
    post = asyncio.run(edit_news_post(article))
    assert post.category == "news"
    assert len(post.persian_caption) <= 1024
    assert "&lt;Servers&gt;" in post.persian_caption
    assert "https://thehackernews.com/2026/12/linux-ransomware.html" in post.persian_caption
    assert post.image_prompt


def test_create_cve_alert_card_returns_valid_png() -> None:
    alert = VulnerabilityAlert(
        cve_id="CVE-2026-5555",
        title="Fortinet Auth Bypass",
        vendor_product="Fortinet FortiOS",
        severity="CRITICAL",
        cvss_score=9.8,
        is_kev=True,
        description="Unauthenticated remote attacker can bypass admin login.",
    )
    png_bytes = create_cve_alert_card(alert)
    img = Image.open(io.BytesIO(png_bytes))
    assert img.format == "PNG"
    assert img.size == (1024, 576)


def test_generate_news_image_falls_back_to_pillow_when_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken_get(*_args, **_kwargs):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(httpx.AsyncClient, "get", broken_get)
    img_bytes = asyncio.run(
        generate_news_image(
            prompt="cybersecurity shield",
            fallback_title="Zero-Day Patched in OpenSSL",
            source_name="BleepingComputer",
        )
    )
    img = Image.open(io.BytesIO(img_bytes))
    assert img.format == "PNG"
    assert img.size == (1024, 576)


def test_persian_news_card_reshaping() -> None:
    raw = "دیجیاتو (امنیت)"
    shaped = _shape_text(raw)
    assert shaped != raw
    png_bytes = create_news_card_fallback("هشدار امنیتی جدید برای سرورهای لینوکس", source_name=raw)
    img = Image.open(io.BytesIO(png_bytes))
    assert img.format == "PNG"
    assert img.size == (1024, 576)


def test_extract_article_text_and_rich_editorial_cve_links(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import ai_editor
    from app.collectors.rss_collector import extract_article_text

    html_doc = (
        "<html><head><script>bad()</script></head><body>"
        "<p>This is a detailed cybersecurity report about CVE-2026-18051 affecting WordPress sites worldwide.</p>"
        "<p>Administrators should upgrade plugins immediately and inspect server logs for suspicious files.</p>"
        "</body></html>"
    )
    excerpt = extract_article_text(html_doc)
    assert "bad()" not in excerpt
    assert "CVE-2026-18051" in excerpt

    async def fake_llm(system_prompt: str, user_prompt: str) -> str:
        return (
            '{"title_fa": "موج جدید حمله به وردپرس", '
            '"summary_fa": "مهاجمان هزاران سایت وردپرسی را هدف قرار داده‌اند.", '
            '"root_cause_fa": "آسیب‌پذیری بحرانی CVE-2026-18051 در افزونه کش مورد سوءاستفاده قرار گرفته است.", '
            '"actions_fa": ["افزونه را آپدیت کنید", "لاگ‌ها را بررسی کنید", "دسترسی ادمین را چک کنید"], '
            '"note_fa": "ظاهر عادی سایت تضمینی برای سالم بودن آن نیست.", '
            '"image_prompt": "dark wordpress cyber shield"}'
        )

    monkeypatch.setattr(ai_editor, "chat_completion", fake_llm)
    article = NewsArticle(
        item_id="rss:wp1",
        source_name="BleepingComputer",
        title="WordPress Wave",
        summary="Short summary",
        url="https://www.bleepingcomputer.com/news/security/wp-wave/",
    )
    post = asyncio.run(edit_news_post(article, full_text=excerpt))
    assert "ریشه فنی" in post.persian_caption
    assert "اقدامات لازم برای مدیران" in post.persian_caption
    assert "نکته مهم" in post.persian_caption
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-18051" in post.persian_caption
