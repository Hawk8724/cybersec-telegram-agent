"""Personal CyberSec AI Research Agent combining NVD CVE, Telegram channels, and DuckDuckGo."""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

import httpx

from app.collectors.cve_collector import fetch_nvd_cve_by_id
from app.config import settings
from app.llm_client import chat_completion
from app.mtproto_reader import search_telegram_channels

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_DDG_LINK_RE = re.compile(
    r'<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_DDG_SNIPPET_RE = re.compile(
    r'class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div|span)>',
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^>]+>")


def _clean_html(raw: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(_TAG_RE.sub("", raw or ""))).strip()


def _unwrap_ddg_url(href: str) -> str:
    qs = parse_qs(urlparse(href).query)
    return qs["uddg"][0] if qs.get("uddg") else href


async def search_web_duckduckgo(query: str, max_results: int = 3) -> list[dict[str, str]]:
    """Free live web search via DuckDuckGo HTML endpoint (no API key)."""
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            resp = await client.post(
                "https://html.duckduckgo.com/html/",
                data={"q": f"{query} cybersecurity"},
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
            )
            resp.raise_for_status()
            body = resp.text
        links = _DDG_LINK_RE.findall(body)
        snippets = _DDG_SNIPPET_RE.findall(body)
        results: list[dict[str, str]] = []
        for idx, (href, raw_title) in enumerate(links[:max_results]):
            title = _clean_html(raw_title)
            url = _unwrap_ddg_url(html.unescape(href))
            snippet = _clean_html(snippets[idx]) if idx < len(snippets) else title
            if url and title:
                results.append({"title": title, "url": url, "content": snippet or title})
        return results
    except Exception:
        return []


async def answer_cyber_question(question: str, db_path: Path | None = None) -> str:
    """Investigate a user cybersecurity question across CVE, Telegram channels, and Web."""
    cleaned = (question or "").strip()
    if not cleaned:
        return "لطفاً سؤال خود را بعد از دستور /ask بنویسید."

    evidences: list[str] = []
    source_links: list[str] = []

    for cve_id in list(dict.fromkeys(_CVE_RE.findall(cleaned.upper())))[:2]:
        alert = await fetch_nvd_cve_by_id(cve_id)
        if alert:
            evidences.append(
                f"[NVD {alert.cve_id}] Severity={alert.severity}, CVSS={alert.cvss_score}: {alert.description}"
            )
            if alert.source_url:
                source_links.append(alert.source_url)

    tg_hits = await search_telegram_channels(cleaned, limit=3, db_path=db_path)
    for hit in tg_hits:
        evidences.append(f"[Telegram {hit['channel']}] {hit['text'][:300]}")

    web_hits = await search_web_duckduckgo(cleaned, max_results=3)
    for wh in web_hits:
        evidences.append(f"[Web - {wh['title']}] {wh['content']}")
        if wh.get("url"):
            source_links.append(wh["url"])

    if not evidences:
        evidences.append("No external evidence found; answer using verified cybersecurity best practices.")

    now_utc = datetime.now(timezone.utc)
    now_local = now_utc.astimezone(ZoneInfo(settings.TIMEZONE_NAME))
    time_ctx = f"Current time: {now_local.strftime('%Y-%m-%d %H:%M')} Tehran ({now_utc.strftime('%Y-%m-%d %H:%M')} UTC)."

    ai_reply = await chat_completion(
        system_prompt=(
            f"You are CyberSec Sentinel, a sharp Persian cybersecurity research assistant. {time_ctx} "
            "Answer concisely in Persian using plain text (no markdown symbols like ** or #). "
            "Include practical mitigation steps when relevant."
        ),
        user_prompt=f"Question: {cleaned}\n\nEvidence:\n" + "\n".join(evidences),
    )

    body = ai_reply or "\n".join(f"• {ev[:260]}" for ev in evidences[:4])
    safe_body = html.escape(body[:3300])

    links_block = ""
    if source_links:
        formatted_links = "\n".join(
            f'• <a href="{html.escape(u, quote=True)}">{html.escape(u[:65])}</a>'
            for u in list(dict.fromkeys(source_links))[:3]
            if u.startswith(("http://", "https://"))
        )
        if formatted_links:
            links_block = f"\n\n🔗 <b>منابع:</b>\n{formatted_links}"

    return f"🔎 <b>نتیجه تحقیق:</b>\n{safe_body}{links_block}"
