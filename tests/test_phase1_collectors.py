"""Tests for Phase 1: Config, SQLite storage deduplication, CISA KEV, NVD 2.0, and RSS."""

from __future__ import annotations

from pathlib import Path

from app.collectors.cve_collector import parse_cisa_kev_payload, parse_nvd_payload
from app.collectors.rss_collector import parse_rss_xml
from app.storage import (
    count_posted_items,
    get_bot_state,
    is_already_posted,
    mark_posted,
    save_channel_message,
    search_cached_channel_messages,
    set_bot_state,
)


def test_storage_deduplication_and_channel_cache(tmp_path: Path) -> None:
    db = tmp_path / "phase1.db"
    assert is_already_posted("CVE-2026-1001", db_path=db) is False
    mark_posted("CVE-2026-1001", "cve", "Critical RCE", "https://nvd.nist.gov", db_path=db)
    assert is_already_posted("CVE-2026-1001", db_path=db) is True
    assert count_posted_items(db_path=db) == 1

    # Duplicate mark_posted should be ignored cleanly
    mark_posted("CVE-2026-1001", "cve", "Critical RCE", db_path=db)
    assert count_posted_items(db_path=db) == 1

    save_channel_message("@cybernews", 42, "New Fortinet zero-day CVE-2026-1001 active", "2026-12-24", db_path=db)
    hits = search_cached_channel_messages("Fortinet", db_path=db)
    assert len(hits) == 1
    assert hits[0]["message_id"] == 42

    set_bot_state("paused", "true", db_path=db)
    assert get_bot_state("paused", db_path=db) == "true"


def test_parse_cisa_kev_payload() -> None:
    sample = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-0001",
                "vendorProject": "Apache",
                "product": "HTTP Server",
                "vulnerabilityName": "Apache Path Traversal",
                "shortDescription": "Allows remote file read.",
                "requiredAction": "Upgrade to 2.4.65 immediately.",
                "dateAdded": "2026-12-20",
            }
        ]
    }
    alerts = parse_cisa_kev_payload(sample, limit=5)
    assert len(alerts) == 1
    assert alerts[0].cve_id == "CVE-2026-0001"
    assert alerts[0].is_kev is True
    assert alerts[0].severity == "CRITICAL"
    assert "Upgrade to 2.4.65" in alerts[0].remediation


def test_parse_nvd_payload_filters_by_cvss_and_supports_v4() -> None:
    sample = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-2001",
                    "published": "2026-12-22T10:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Critical auth bypass."}],
                    "metrics": {
                        "cvssMetricV40": [
                            {"cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                    "references": [{"url": "https://vendor.example/advisory"}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2018-25446",
                    "descriptions": [{"lang": "en", "value": "Old 2018 bug republished recently."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 8.7, "baseSeverity": "HIGH"}}
                        ]
                    },
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-2002",
                    "descriptions": [{"lang": "en", "value": "Minor info leak."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 4.3, "baseSeverity": "MEDIUM"}}
                        ]
                    },
                }
            },
        ]
    }
    alerts = parse_nvd_payload(sample, min_cvss=7.0)
    assert len(alerts) == 1
    assert alerts[0].cve_id == "CVE-2026-2001"
    assert alerts[0].cvss_score == 9.3
    assert alerts[0].severity == "CRITICAL"


def test_parse_rss_xml() -> None:
    xml = """<?xml version="1.0" encoding="UTF-8" ?>
    <rss version="2.0">
      <channel>
        <title>The Hacker News</title>
        <item>
          <title>Critical OpenSSH Flaw Patched</title>
          <link>https://thehackernews.com/2026/12/openssh-flaw.html</link>
          <description>&lt;p&gt;Admins urged to patch immediately.&lt;/p&gt;</description>
          <pubDate>Thu, 24 Dec 2026 08:00:00 GMT</pubDate>
        </item>
      </channel>
    </rss>"""
    articles = parse_rss_xml("The Hacker News", xml, limit=3)
    assert len(articles) == 1
    assert articles[0].item_id.startswith("rss:")
    assert articles[0].title == "Critical OpenSSH Flaw Patched"
    assert "<p>" not in articles[0].summary


def test_persian_feed_filters_non_security_and_stale_news() -> None:
    from datetime import datetime, timedelta, timezone

    fresh_dt = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    old_dt = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%a, %d %b %Y %H:%M:%S GMT")

    xml = f"""<?xml version="1.0" encoding="UTF-8" ?>
    <rss version="2.0">
      <channel>
        <item>
          <title>قیمت گوشی جدید سامسونگ اعلام شد</title>
          <link>https://www.zoomit.ir/mobile/1</link>
          <description>بررسی گوشی جدید</description>
          <pubDate>{fresh_dt}</pubDate>
        </item>
        <item>
          <title>آسیب‌پذیری خطرناک جدید در سرورهای لینوکس</title>
          <link>https://www.zoomit.ir/security/2</link>
          <description>هشدار امنیت سایبری و باج‌افزار</description>
          <pubDate>{fresh_dt}</pubDate>
        </item>
        <item>
          <title>هک قدیمی سال گذشته</title>
          <link>https://www.zoomit.ir/security/3</link>
          <description>آسیب‌پذیری قدیمی</description>
          <pubDate>{old_dt}</pubDate>
        </item>
      </channel>
    </rss>"""
    articles = parse_rss_xml("زومیت (امنیت)", xml, limit=5, max_age_days=7)
    assert len(articles) == 1
    assert articles[0].url == "https://www.zoomit.ir/security/2"
