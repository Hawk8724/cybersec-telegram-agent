"""Tests for Phase 3 & 4: MTProto fallback, Research Agent, Publisher, and Bot setup."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from app import main as app_main
from app import mtproto_reader, publisher, research_agent
from app.models import NewsArticle, VulnerabilityAlert
from app.storage import is_already_posted, save_channel_message, set_bot_state


def test_mtproto_graceful_when_unconfigured(tmp_path: Path) -> None:
    db = tmp_path / "mt.db"
    assert mtproto_reader.is_mtproto_configured() is False
    synced = asyncio.run(mtproto_reader.sync_monitored_channels(db_path=db))
    assert synced == 0

    save_channel_message("@secfeed", 1, "Fortinet SSL-VPN RCE alert", "2026-12-24", db_path=db)
    hits = asyncio.run(mtproto_reader.search_telegram_channels("Fortinet", db_path=db))
    assert len(hits) == 1


def test_research_agent_combines_cve_telegram_and_web(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = tmp_path / "agent.db"
    save_channel_message("@secfeed", 7, "CVE-2026-7777 discussed in channel", "2026-12-24", db_path=db)

    async def fake_nvd(cve_id: str):
        return VulnerabilityAlert(
            cve_id=cve_id,
            title="Test Vuln",
            severity="CRITICAL",
            cvss_score=9.8,
            description="Critical RCE in test service.",
            source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        )

    async def fake_ddg(query: str, max_results: int = 3):
        return [{"title": "Vendor Patch", "url": "https://vendor.example/patch", "content": "Apply patch 2.1."}]

    monkeypatch.setattr(research_agent, "fetch_nvd_cve_by_id", fake_nvd)
    monkeypatch.setattr(research_agent, "search_web_duckduckgo", fake_ddg)

    reply = asyncio.run(research_agent.answer_cyber_question("CVE-2026-7777 چیه؟", db_path=db))
    assert "نتیجه تحقیق" in reply
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-7777" in reply
    assert "https://vendor.example/patch" in reply


def test_publisher_cve_and_news_cycles_deduplicate_and_respect_pause(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = tmp_path / "pub.db"
    bot = MagicMock()
    bot.send_photo = AsyncMock()

    async def fake_kev(limit: int = 5):
        return [
            VulnerabilityAlert(
                cve_id="CVE-2026-8888",
                title="KEV Bug",
                vendor_product="TestApp",
                severity="CRITICAL",
                is_kev=True,
                description="Active exploit.",
                remediation="Update now.",
                source_url="https://nvd.nist.gov/vuln/detail/CVE-2026-8888",
            )
        ]

    async def fake_nvd(days: int = 3):
        return []

    async def fake_rss(limit_per_feed: int = 4):
        return [
            NewsArticle(
                item_id="rss:test1",
                source_name="The Hacker News",
                title="Test Security News",
                summary="Details about patch.",
                url="https://thehackernews.com/test1",
            )
        ]

    async def fake_img(*_args, **_kwargs):
        return b"PNGDATA"

    monkeypatch.setattr(publisher, "fetch_cisa_kev", fake_kev)
    monkeypatch.setattr(publisher, "fetch_recent_high_nvd_cves", fake_nvd)
    monkeypatch.setattr(publisher, "fetch_rss_news", fake_rss)
    monkeypatch.setattr(publisher, "generate_news_image", fake_img)

    async def fake_excerpt(_url: str):
        return ""

    monkeypatch.setattr(publisher, "fetch_article_excerpt", fake_excerpt)

    c1 = asyncio.run(publisher.run_cve_cycle(bot, "-100123", db_path=db))
    n1 = asyncio.run(publisher.run_news_cycle(bot, "-100123", db_path=db))
    assert c1 == 1
    assert n1 == 1
    assert bot.send_photo.await_count == 2
    assert is_already_posted("CVE-2026-8888", db_path=db) is True

    # Second run should post 0 because of SQLite deduplication
    c2 = asyncio.run(publisher.run_cve_cycle(bot, "-100123", db_path=db))
    n2 = asyncio.run(publisher.run_news_cycle(bot, "-100123", db_path=db))
    assert c2 == 0
    assert n2 == 0

    # Paused state should skip posting
    set_bot_state("paused", "true", db_path=db)
    assert asyncio.run(publisher.run_cve_cycle(bot, "-100123", db_path=db)) == 0


def test_build_application_registers_handlers_and_jobs() -> None:
    app = app_main.build_application(token="123456:TESTTOKEN")
    assert len(app.handlers[0]) >= 9
    assert app.job_queue is not None
    assert len(app.job_queue.get_jobs_by_name("cve_monitor")) == 1
    assert len(app.job_queue.get_jobs_by_name("news_monitor")) == 1
