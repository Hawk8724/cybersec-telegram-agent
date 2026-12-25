"""Telegram Bot publisher, scheduled threat/news cycles, and command handlers."""

from __future__ import annotations

import html
import io
import logging
from pathlib import Path

from telegram import Bot, Update
from telegram.ext import ContextTypes

from app.ai_editor import edit_news_post, edit_vulnerability_post
from app.collectors.cve_collector import (
    fetch_cisa_kev,
    fetch_nvd_cve_by_id,
    fetch_recent_high_nvd_cves,
)
from app.collectors.rss_collector import fetch_article_excerpt, fetch_rss_news
from app.config import settings
from app.content_series import (
    build_case_study_post,
    build_mitre_post,
    build_network_tip_post,
    build_tool_post,
    pick_quiz,
)
from app.mtproto_reader import is_mtproto_configured, search_telegram_channels
from app.research_agent import answer_cyber_question
from app.storage import (
    count_posted_items,
    get_bot_state,
    is_already_posted,
    mark_posted,
    set_bot_state,
)
from app.visual_engine import create_cve_alert_card, generate_news_image

logger = logging.getLogger(__name__)


def _is_authorized(update: Update) -> bool:
    admins = settings.admin_ids
    if not admins:
        return True
    user = update.effective_user
    return bool(user and user.id in admins)


async def run_cve_cycle(
    bot: Bot,
    chat_id: str | int,
    db_path: Path | None = None,
) -> int:
    """Fetch new KEV/NVD vulnerabilities, generate alert cards, and post to Telegram."""
    if get_bot_state("paused", "false", db_path=db_path) == "true":
        return 0

    kev_alerts = await fetch_cisa_kev(limit=5)
    nvd_alerts = await fetch_recent_high_nvd_cves(days=3)

    combined = []
    seen_ids: set[str] = set()
    for alert in [*kev_alerts, *nvd_alerts]:
        if alert.cve_id not in seen_ids:
            seen_ids.add(alert.cve_id)
            combined.append(alert)

    posted = 0
    for alert in combined:
        if posted >= settings.MAX_ITEMS_PER_RUN:
            break
        if is_already_posted(alert.cve_id, db_path=db_path):
            continue

        post = await edit_vulnerability_post(alert)
        card_bytes = create_cve_alert_card(alert)
        photo = io.BytesIO(card_bytes)
        photo.name = f"{alert.cve_id}.png"

        await bot.send_photo(
            chat_id=chat_id,
            photo=photo,
            caption=post.persian_caption,
            parse_mode="HTML",
        )
        mark_posted(alert.cve_id, "cve", alert.title, alert.source_url, db_path=db_path)
        posted += 1
    return posted


async def run_news_cycle(
    bot: Bot,
    chat_id: str | int,
    db_path: Path | None = None,
) -> int:
    """Fetch new RSS cybersecurity articles, generate visuals, and post to Telegram."""
    if get_bot_state("paused", "false", db_path=db_path) == "true":
        return 0

    articles = await fetch_rss_news(limit_per_feed=4)
    posted = 0
    for article in articles:
        if posted >= settings.MAX_ITEMS_PER_RUN:
            break
        if is_already_posted(article.item_id, db_path=db_path):
            continue

        full_text = await fetch_article_excerpt(article.url)
        post = await edit_news_post(article, full_text=full_text)
        img_bytes = await generate_news_image(
            prompt=post.image_prompt,
            fallback_title=article.title,
            source_name=article.source_name,
        )
        photo = io.BytesIO(img_bytes)
        photo.name = "news.png"

        if len(post.persian_caption) <= 950:
            await bot.send_photo(
                chat_id=chat_id,
                photo=photo,
                caption=post.persian_caption,
                parse_mode="HTML",
            )
        else:
            await bot.send_photo(
                chat_id=chat_id,
                photo=photo,
                caption=f"📰 <b>{html.escape(article.title[:180])}</b>",
                parse_mode="HTML",
            )
            await bot.send_message(
                chat_id=chat_id,
                text=post.persian_caption,
                parse_mode="HTML",
                disable_web_page_preview=True,
            )
        mark_posted(article.item_id, "news", article.title, article.url, db_path=db_path)
        posted += 1
    return posted


async def _publish_series_photo(
    bot: Bot,
    chat_id: str | int,
    item_id: str,
    category: str,
    caption: str,
    image_prompt: str,
    title: str,
    db_path: Path | None = None,
) -> None:
    img_bytes = await generate_news_image(
        prompt=image_prompt,
        fallback_title=title,
        source_name="CyberSec Sentinel",
    )
    photo = io.BytesIO(img_bytes)
    photo.name = f"{category}.png"
    await bot.send_photo(
        chat_id=chat_id,
        photo=photo,
        caption=caption,
        parse_mode="HTML",
    )
    mark_posted(item_id, category, title, "", db_path=db_path)


async def run_tool_cycle(bot: Bot, chat_id: str | int, db_path: Path | None = None) -> int:
    if get_bot_state("paused", "false", db_path=db_path) == "true":
        return 0
    item_id, caption, prompt, title = await build_tool_post(db_path=db_path)
    await _publish_series_photo(bot, chat_id, item_id, "tool", caption, prompt, title, db_path=db_path)
    return 1


async def run_case_study_cycle(bot: Bot, chat_id: str | int, db_path: Path | None = None) -> int:
    if get_bot_state("paused", "false", db_path=db_path) == "true":
        return 0
    item_id, caption, prompt, title = await build_case_study_post(db_path=db_path)
    await _publish_series_photo(bot, chat_id, item_id, "case", caption, prompt, title, db_path=db_path)
    return 1


async def run_network_tip_cycle(bot: Bot, chat_id: str | int, db_path: Path | None = None) -> int:
    if get_bot_state("paused", "false", db_path=db_path) == "true":
        return 0
    item_id, caption, prompt, title = await build_network_tip_post(db_path=db_path)
    await _publish_series_photo(bot, chat_id, item_id, "network", caption, prompt, title, db_path=db_path)
    return 1


async def run_mitre_cycle(bot: Bot, chat_id: str | int, db_path: Path | None = None) -> int:
    if get_bot_state("paused", "false", db_path=db_path) == "true":
        return 0
    item_id, caption, prompt, title = await build_mitre_post(db_path=db_path)
    await _publish_series_photo(bot, chat_id, item_id, "mitre", caption, prompt, title, db_path=db_path)
    return 1


async def run_quiz_cycle(bot: Bot, chat_id: str | int, db_path: Path | None = None) -> int:
    if get_bot_state("paused", "false", db_path=db_path) == "true":
        return 0
    quiz = pick_quiz(db_path=db_path)
    await bot.send_poll(
        chat_id=chat_id,
        question=f"🧠 کوییز امنیت سایبری:\n{quiz['question']}",
        options=quiz["options"],
        type="quiz",
        correct_option_id=quiz["correct_id"],
        explanation=quiz["explanation"],
        is_anonymous=True,
    )
    mark_posted(quiz["id"], "quiz", quiz["question"], "", db_path=db_path)
    return 1


async def scheduled_cve_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = settings.TELEGRAM_TARGET_CHAT_ID.strip()
    if not chat_id:
        return
    try:
        await run_cve_cycle(context.bot, chat_id)
    except Exception as exc:
        logger.error("scheduled_cve_job failed: %s", exc)


async def scheduled_news_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = settings.TELEGRAM_TARGET_CHAT_ID.strip()
    if not chat_id:
        return
    try:
        await run_news_cycle(context.bot, chat_id)
    except Exception as exc:
        logger.error("scheduled_news_job failed: %s", exc)


async def scheduled_tool_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = settings.TELEGRAM_TARGET_CHAT_ID.strip()
    if chat_id:
        try:
            await run_tool_cycle(context.bot, chat_id)
        except Exception as exc:
            logger.error("scheduled_tool_job failed: %s", exc)


async def scheduled_case_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = settings.TELEGRAM_TARGET_CHAT_ID.strip()
    if chat_id:
        try:
            await run_case_study_cycle(context.bot, chat_id)
        except Exception as exc:
            logger.error("scheduled_case_job failed: %s", exc)


async def scheduled_network_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = settings.TELEGRAM_TARGET_CHAT_ID.strip()
    if chat_id:
        try:
            await run_network_tip_cycle(context.bot, chat_id)
        except Exception as exc:
            logger.error("scheduled_network_job failed: %s", exc)


async def scheduled_mitre_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = settings.TELEGRAM_TARGET_CHAT_ID.strip()
    if chat_id:
        try:
            await run_mitre_cycle(context.bot, chat_id)
        except Exception as exc:
            logger.error("scheduled_mitre_job failed: %s", exc)


async def scheduled_quiz_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = settings.TELEGRAM_TARGET_CHAT_ID.strip()
    if chat_id:
        try:
            await run_quiz_cycle(context.bot, chat_id)
        except Exception as exc:
            logger.error("scheduled_quiz_job failed: %s", exc)


async def start_cmd(update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    await msg.reply_text(
        "🛡 <b>CyberSec Sentinel</b> فعال است.\n\n"
        "دستورها:\n"
        "• /ask &lt;سؤال&gt; — تحقیق هوشمند امنیت سایبری\n"
        "• /cve &lt;CVE-ID&gt; — بررسی آسیب‌پذیری و راه‌حل رفع\n"
        "• /tool — ارسال معرفی ابزار امنیتی/OSINT\n"
        "• /case — ارسال پرونده هک تاریخی\n"
        "• /net — ارسال نکته امنیت شبکه\n"
        "• /mitre — ارسال تکنیک MITRE ATT&amp;CK\n"
        "• /quiz — ارسال کوییز امنیتی\n"
        "• /latest — دریافت فوری اخبار و CVEها\n"
        "• /status | /pause | /resume | /chatid",
        parse_mode="HTML",
    )


async def chatid_cmd(update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not update.effective_chat:
        return
    await msg.reply_text(
        f"🆔 Chat ID: <code>{update.effective_chat.id}</code>",
        parse_mode="HTML",
    )


async def status_cmd(update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    paused = get_bot_state("paused", "false")
    target = settings.TELEGRAM_TARGET_CHAT_ID.strip() or "تنظیم‌نشده"
    mtproto = "فعال" if is_mtproto_configured() else "غیرفعال (اختیاری)"
    await msg.reply_text(
        f"📊 <b>وضعیت CyberSec Sentinel</b>\n"
        f"• مدل AI: <code>{html.escape(settings.active_llm_provider)}</code>\n"
        f"• MTProto: {mtproto}\n"
        f"• گروه هدف: <code>{html.escape(target)}</code>\n"
        f"• ارسال خودکار: {'متوقف' if paused == 'true' else 'فعال'}\n"
        f"• کل پست‌های منتشرشده: {count_posted_items()}",
        parse_mode="HTML",
    )


async def pause_cmd(update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    if not _is_authorized(update):
        await msg.reply_text("⛔ دسترسی مجاز نیست.")
        return
    set_bot_state("paused", "true")
    await msg.reply_text("⏸ ارسال خودکار متوقف شد.")


async def resume_cmd(update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    if not _is_authorized(update):
        await msg.reply_text("⛔ دسترسی مجاز نیست.")
        return
    set_bot_state("paused", "false")
    await msg.reply_text("▶️ ارسال خودکار دوباره فعال شد.")


async def ask_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    query = " ".join(context.args) if context.args else ""
    if not query.strip():
        await msg.reply_text("مثال: /ask آخرین آسیب‌پذیری Fortinet چیه؟")
        return
    reply = await answer_cyber_question(query)
    await msg.reply_text(reply, parse_mode="HTML", disable_web_page_preview=True)


async def tgsearch_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    query = " ".join(context.args) if context.args else ""
    if not query.strip():
        await msg.reply_text("مثال: /tgsearch Fortinet")
        return
    hits = await search_telegram_channels(query, limit=5)
    if not hits:
        await msg.reply_text("موردی در کانال‌های ذخیره‌شده یافت نشد.")
        return
    lines = ["🔎 <b>نتایج کانال‌های تلگرام:</b>"]
    for h in hits:
        lines.append(f"• <b>{html.escape(h['channel'])}</b>: {html.escape(h['text'][:200])}")
    await msg.reply_text("\n".join(lines), parse_mode="HTML")


async def cve_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    cve_id = (context.args[0] if context.args else "").strip().upper()
    if not cve_id.startswith("CVE-"):
        await msg.reply_text("مثال: /cve CVE-2024-3094")
        return
    alert = await fetch_nvd_cve_by_id(cve_id)
    if not alert:
        await msg.reply_text(f"اطلاعاتی برای {html.escape(cve_id)} در NVD یافت نشد.")
        return
    post = await edit_vulnerability_post(alert)
    card = io.BytesIO(create_cve_alert_card(alert))
    card.name = f"{alert.cve_id}.png"
    await msg.reply_photo(photo=card, caption=post.persian_caption, parse_mode="HTML")


async def latest_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not update.effective_chat:
        return
    if not _is_authorized(update):
        await msg.reply_text("⛔ دسترسی مجاز نیست.")
        return
    target = settings.TELEGRAM_TARGET_CHAT_ID.strip() or update.effective_chat.id
    cve_count = await run_cve_cycle(context.bot, target)
    news_count = await run_news_cycle(context.bot, target)
    await msg.reply_text(f"✅ ارسال شد: {cve_count} آسیب‌پذیری و {news_count} خبر جدید.")


async def tool_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not update.effective_chat or not _is_authorized(update):
        return
    target = settings.TELEGRAM_TARGET_CHAT_ID.strip() or update.effective_chat.id
    await run_tool_cycle(context.bot, target)


async def case_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not update.effective_chat or not _is_authorized(update):
        return
    target = settings.TELEGRAM_TARGET_CHAT_ID.strip() or update.effective_chat.id
    await run_case_study_cycle(context.bot, target)


async def net_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not update.effective_chat or not _is_authorized(update):
        return
    target = settings.TELEGRAM_TARGET_CHAT_ID.strip() or update.effective_chat.id
    await run_network_tip_cycle(context.bot, target)


async def mitre_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not update.effective_chat or not _is_authorized(update):
        return
    target = settings.TELEGRAM_TARGET_CHAT_ID.strip() or update.effective_chat.id
    await run_mitre_cycle(context.bot, target)


async def quiz_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not update.effective_chat or not _is_authorized(update):
        return
    target = settings.TELEGRAM_TARGET_CHAT_ID.strip() or update.effective_chat.id
    await run_quiz_cycle(context.bot, target)
