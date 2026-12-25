"""Async cybersecurity RSS news collector (English & Persian sources with freshness filtering)."""

from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Mapping

import feedparser
import httpx

from app.config import settings
from app.models import NewsArticle

DEFAULT_RSS_FEEDS: dict[str, str] = {
    "Max Intel": "https://maxintel.org/feed.xml",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "The Record": "https://therecord.media/feed",
    "زومیت (امنیت)": "https://www.zoomit.ir/feed/",
    "دیجیاتو (امنیت)": "https://digiato.com/feed",
}

_GENERAL_PERSIAN_FEEDS = {"زومیت (امنیت)", "دیجیاتو (امنیت)"}
_PERSIAN_SECURITY_KEYWORDS: tuple[str, ...] = (
    "امنیت",
    "سایبری",
    "هک",
    "هکر",
    "نفوذ",
    "آسیب‌پذیری",
    "آسیب پذیری",
    "باج‌افزار",
    "باج افزار",
    "بدافزار",
    "فیشینگ",
    "درز اطلاعات",
    "لو رفتن",
    "اپدیت امنیتی",
    "cve",
    "zero-day",
    "زیرو دی",
    "ransomware",
)

_TAG_RE = re.compile(r"<[^>]+>")
_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", re.IGNORECASE | re.DOTALL)
_P_TAG_RE = re.compile(r"<p[^>]*>(.*?)</p>", re.IGNORECASE | re.DOTALL)


def _strip_html(raw: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(_TAG_RE.sub("", raw or ""))).strip()


def extract_article_text(html_body: str, max_chars: int = 3500) -> str:
    """Extract clean paragraph text from an HTML article body."""
    cleaned_html = _SCRIPT_STYLE_RE.sub(" ", html_body or "")
    paragraphs = [_strip_html(p) for p in _P_TAG_RE.findall(cleaned_html)]
    substantial = [p for p in paragraphs if len(p) >= 40]
    joined = "\n".join(substantial) if substantial else _strip_html(cleaned_html)
    return joined[:max_chars].strip()


async def fetch_article_excerpt(url: str, max_chars: int = 3500) -> str:
    """Fetch full article HTML and return clean excerpt text, or '' on error."""
    cleaned = (url or "").strip()
    if not cleaned.startswith(("http://", "https://")):
        return ""
    try:
        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
        ) as client:
            resp = await client.get(cleaned)
            resp.raise_for_status()
            return extract_article_text(resp.text, max_chars=max_chars)
    except Exception:
        return ""


def _parse_entry_dt(raw_date: str) -> datetime | None:
    cleaned = (raw_date or "").strip()
    if not cleaned:
        return None
    try:
        dt = parsedate_to_datetime(cleaned)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _is_security_relevant(source_name: str, title: str, summary: str) -> bool:
    if source_name not in _GENERAL_PERSIAN_FEEDS:
        return True
    haystack = f"{title} {summary}".lower()
    return any(kw in haystack for kw in _PERSIAN_SECURITY_KEYWORDS)


def parse_rss_xml(
    source_name: str,
    xml_text: str,
    limit: int = 5,
    max_age_days: int | None = None,
) -> list[NewsArticle]:
    """Parse RSS/Atom XML text into fresh, normalized NewsArticle models."""
    parsed = feedparser.parse(xml_text)
    age_days = settings.MAX_NEWS_AGE_DAYS if max_age_days is None else max_age_days
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, age_days))

    candidates: list[tuple[datetime, NewsArticle]] = []
    for entry in parsed.entries or []:
        title = _strip_html(entry.get("title", ""))
        url = (entry.get("link") or "").strip()
        summary = _strip_html(entry.get("summary") or entry.get("description") or "")
        if not title or not url:
            continue
        if not _is_security_relevant(source_name, title, summary):
            continue

        raw_pub = (entry.get("published") or entry.get("updated") or "").strip()
        dt = _parse_entry_dt(raw_pub)
        if dt is not None and dt < cutoff:
            continue
        sort_dt = dt or datetime.now(timezone.utc)

        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        candidates.append(
            (
                sort_dt,
                NewsArticle(
                    item_id=f"rss:{digest}",
                    source_name=source_name,
                    title=title,
                    summary=summary[:700],
                    url=url,
                    published_at=sort_dt.isoformat(),
                    raw_text=f"{title}\n{summary}",
                ),
            )
        )

    candidates.sort(key=lambda pair: pair[0], reverse=True)
    return [art for _, art in candidates[:limit]]


async def fetch_rss_news(
    feeds: Mapping[str, str] | None = None,
    limit_per_feed: int = 3,
) -> list[NewsArticle]:
    """Fetch and parse all cybersecurity RSS feeds asynchronously, newest first."""
    target_feeds = feeds if feeds is not None else DEFAULT_RSS_FEEDS
    collected: list[NewsArticle] = []

    async with httpx.AsyncClient(
        timeout=15.0,
        follow_redirects=True,
        headers={"User-Agent": "CyberSecSentinelBot/1.0"},
    ) as client:
        for name, url in target_feeds.items():
            try:
                resp = await client.get(url)
                resp.raise_for_status()
                collected.extend(parse_rss_xml(name, resp.text, limit=limit_per_feed))
            except Exception:
                continue

    collected.sort(key=lambda a: a.published_at, reverse=True)
    return collected
