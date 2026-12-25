"""AI Editor for Persian cybersecurity news, CVE alerts, and remediation advice."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from app.config import settings
from app.llm_client import chat_completion
from app.models import NewsArticle, PublishedPost, VulnerabilityAlert

_MAX_CAPTION_BODY = 820
_CVE_LINK_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.IGNORECASE)


def _linkify_cves(escaped_html: str) -> str:
    return _CVE_LINK_RE.sub(
        lambda m: f'<a href="https://nvd.nist.gov/vuln/detail/{m.group(1).upper()}">{m.group(1).upper()}</a>',
        escaped_html,
    )


def _severity_badge(severity: str) -> str:
    return {
        "CRITICAL": "🔴 بحرانی (CRITICAL)",
        "HIGH": "🟠 بالا (HIGH)",
        "MEDIUM": "🟡 متوسط (MEDIUM)",
        "LOW": "🟢 پایین (LOW)",
    }.get(severity.upper(), "⚪ نامشخص")


def _truncate(text: str, limit: int) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 1)].rstrip() + "…"


def _safe_link(url: str, label: str = "منبع رسمی") -> str:
    cleaned = (url or "").strip()
    if cleaned.startswith(("http://", "https://")):
        return f'<a href="{html.escape(cleaned, quote=True)}">{html.escape(label)}</a>'
    return ""


def _extract_json_dict(raw: str) -> dict | None:
    cleaned = (raw or "").strip()
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(0))
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        return None


def _format_pub_time(raw_ts: str) -> str:
    """Format an ISO/date timestamp into Tehran local time + UTC."""
    cleaned = (raw_ts or "").strip()
    if not cleaned:
        return ""
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        utc_dt = dt.astimezone(timezone.utc)
        local_dt = utc_dt.astimezone(ZoneInfo(settings.TIMEZONE_NAME))
        return f"{local_dt.strftime('%Y-%m-%d %H:%M')} (تهران) | {utc_dt.strftime('%H:%M')} UTC"
    except Exception:
        return cleaned[:16]


def _now_context() -> str:
    now_utc = datetime.now(timezone.utc)
    now_local = now_utc.astimezone(ZoneInfo(settings.TIMEZONE_NAME))
    return f"Current time: {now_local.strftime('%Y-%m-%d %H:%M')} Asia/Tehran ({now_utc.strftime('%Y-%m-%d %H:%M')} UTC)."


async def edit_vulnerability_post(alert: VulnerabilityAlert) -> PublishedPost:
    """Format and translate a CVE/KEV alert into a Telegram-safe Persian HTML caption."""
    ai_summary = ""
    ai_fix = ""

    raw = await chat_completion(
        system_prompt=(
            f"You are a senior cybersecurity analyst. {_now_context()} "
            "Return strictly valid JSON with keys "
            "'summary_fa' (2 concise Persian sentences explaining the vulnerability & risk) and "
            "'fix_fa' (1-2 concise Persian sentences with concrete patch/mitigation steps)."
        ),
        user_prompt=(
            f"CVE: {alert.cve_id}\nVendor/Product: {alert.vendor_product}\n"
            f"Severity: {alert.severity} (CVSS: {alert.cvss_score})\n"
            f"Description: {alert.description}\nRequired Action: {alert.remediation}"
        ),
    )
    if raw:
        parsed = _extract_json_dict(raw)
        if parsed:
            ai_summary = str(parsed.get("summary_fa") or "").strip()
            ai_fix = str(parsed.get("fix_fa") or "").strip()

    summary_text = ai_summary or _truncate(alert.description, 320)
    fix_text = ai_fix or _truncate(
        alert.remediation or "به‌روزرسانی فوری به آخرین نسخه امن و اعمال پچ رسمی سازنده.",
        220,
    )

    kev_line = "\n⚠️ <b>وضعیت:</b> در حال سوءاستفاده فعال (CISA KEV)" if alert.is_kev else ""
    cvss_part = f" | CVSS: <code>{alert.cvss_score}</code>" if alert.cvss_score is not None else ""
    vendor_part = f"\n🎯 <b>محصول:</b> {html.escape(alert.vendor_product)}" if alert.vendor_product else ""
    pub_str = _format_pub_time(alert.published_at)
    pub_line = f"\n🕒 <b>انتشار:</b> <code>{html.escape(pub_str)}</code>" if pub_str else ""
    link_part = f"\n\n🔗 {_safe_link(alert.source_url, 'جزئیات و مرجع CVE')}" if alert.source_url else ""

    caption = (
        f"🛡 <b>هشدار امنیتی: {html.escape(alert.cve_id)}</b>\n"
        f"{_severity_badge(alert.severity)}{cvss_part}"
        f"{kev_line}"
        f"{vendor_part}"
        f"{pub_line}\n\n"
        f"📌 <b>شرح آسیب‌پذیری:</b>\n{html.escape(_truncate(summary_text, 360))}\n\n"
        f"🛠 <b>اقدام فوری و رفع مشکل:</b>\n{html.escape(_truncate(fix_text, 260))}"
        f"{link_part}"
    )

    image_prompt = (
        f"Dark futuristic cybersecurity warning illustration for {alert.cve_id} "
        f"{alert.vendor_product or 'software vulnerability'}, glowing red shield, digital lock, no text"
    )
    return PublishedPost(
        item_id=alert.cve_id,
        category="cve",
        persian_caption=caption[:1020],
        image_prompt=image_prompt,
        source_url=alert.source_url,
    )


async def edit_news_post(article: NewsArticle, full_text: str = "") -> PublishedPost:
    """Rewrite a cybersecurity article into a rich 4-section Persian editorial report."""
    ai_title = ""
    ai_summary = ""
    ai_root_cause = ""
    ai_actions: list[str] = []
    ai_note = ""
    ai_img_prompt = ""

    source_body = (full_text or article.raw_text or article.summary).strip()[:3500]
    raw = await chat_completion(
        system_prompt=(
            f"You are an elite Persian cybersecurity journalist. {_now_context()} "
            "Return strictly valid JSON with keys:\n"
            "- 'title_fa': sharp Persian news headline\n"
            "- 'summary_fa': 2-3 clear Persian sentences with key stats, dates, and affected products\n"
            "- 'root_cause_fa': 1-2 Persian sentences explaining the technical root cause and exact CVE IDs if present\n"
            "- 'actions_fa': list of 3-4 short actionable Persian bullet strings for sysadmins/developers\n"
            "- 'note_fa': 1 concise Persian takeaway/warning sentence\n"
            "- 'image_prompt': short English visual prompt for editorial cyber art (no text in image)"
        ),
        user_prompt=f"Source: {article.source_name}\nTitle: {article.title}\nArticle:\n{source_body}",
    )
    if raw:
        parsed = _extract_json_dict(raw)
        if parsed:
            ai_title = str(parsed.get("title_fa") or "").strip()
            ai_summary = str(parsed.get("summary_fa") or "").strip()
            ai_root_cause = str(parsed.get("root_cause_fa") or "").strip()
            raw_actions = parsed.get("actions_fa")
            if isinstance(raw_actions, list):
                ai_actions = [str(a).strip() for a in raw_actions if str(a).strip()][:5]
            ai_note = str(parsed.get("note_fa") or "").strip()
            ai_img_prompt = str(parsed.get("image_prompt") or "").strip()

    title_text = ai_title or article.title
    summary_text = ai_summary or _truncate(article.summary, _MAX_CAPTION_BODY)
    pub_str = _format_pub_time(article.published_at)
    pub_line = f"\n🕒 <code>{html.escape(pub_str)}</code>" if pub_str else ""

    sections = [
        f"📰 <b>{html.escape(_truncate(title_text, 180))}</b>\n📡 <i>{html.escape(article.source_name)}</i>{pub_line}",
        _linkify_cves(html.escape(summary_text)),
    ]

    if ai_root_cause:
        sections.append(f"🔍 <b>ریشه فنی</b>\n{_linkify_cves(html.escape(ai_root_cause))}")

    if ai_actions:
        bullets = "\n".join(f"• {html.escape(act)}" for act in ai_actions)
        sections.append(f"🛡 <b>اقدامات لازم برای مدیران</b>\n{bullets}")

    if ai_note:
        sections.append(f"⚠️ <b>نکته مهم:</b> {html.escape(ai_note)}")

    if article.url:
        sections.append(f"🔗 {_safe_link(article.url, 'مطالعه گزارش اصلی')}")

    full_report = "\n\n".join(sections)[:3900]

    image_prompt = ai_img_prompt or (
        f"Editorial dark cyberpunk digital illustration representing: {article.title}, "
        "glowing blue and cyan network nodes, sleek modern tech art, no text"
    )
    return PublishedPost(
        item_id=article.item_id,
        category="news",
        persian_caption=full_report,
        image_prompt=image_prompt,
        source_url=article.url,
    )
