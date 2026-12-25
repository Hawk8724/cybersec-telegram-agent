"""Main application entrypoint for CyberSec Telegram Agent."""

from __future__ import annotations

import logging

from telegram.ext import Application, ApplicationBuilder, CommandHandler, ContextTypes

from app.config import settings
from app.publisher import (
    ask_cmd,
    case_cmd,
    chatid_cmd,
    cve_cmd,
    latest_cmd,
    mitre_cmd,
    net_cmd,
    pause_cmd,
    quiz_cmd,
    resume_cmd,
    scheduled_case_job,
    scheduled_cve_job,
    scheduled_mitre_job,
    scheduled_network_job,
    scheduled_news_job,
    scheduled_quiz_job,
    scheduled_tool_job,
    start_cmd,
    status_cmd,
    tgsearch_cmd,
    tool_cmd,
)
from app.storage import init_db

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)


async def _error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logger.error("Unhandled bot error (update=%s): %s", update, context.error)


def build_application(token: str | None = None) -> Application:
    """Build and configure the python-telegram-bot Application with handlers and JobQueue."""
    init_db()
    bot_token = (token if token is not None else settings.TELEGRAM_BOT_TOKEN).strip()
    if not bot_token:
        raise ValueError("TELEGRAM_BOT_TOKEN is required.")

    app = ApplicationBuilder().token(bot_token).build()

    app.add_handler(CommandHandler(["start", "help"], start_cmd))
    app.add_handler(CommandHandler("chatid", chatid_cmd))
    app.add_handler(CommandHandler("status", status_cmd))
    app.add_handler(CommandHandler("pause", pause_cmd))
    app.add_handler(CommandHandler("resume", resume_cmd))
    app.add_handler(CommandHandler("ask", ask_cmd))
    app.add_handler(CommandHandler("tgsearch", tgsearch_cmd))
    app.add_handler(CommandHandler("cve", cve_cmd))
    app.add_handler(CommandHandler("latest", latest_cmd))
    app.add_handler(CommandHandler("tool", tool_cmd))
    app.add_handler(CommandHandler("case", case_cmd))
    app.add_handler(CommandHandler("net", net_cmd))
    app.add_handler(CommandHandler("mitre", mitre_cmd))
    app.add_handler(CommandHandler("quiz", quiz_cmd))
    app.add_error_handler(_error_handler)

    if app.job_queue is not None:
        app.job_queue.run_repeating(
            scheduled_cve_job,
            interval=max(60, settings.CVE_CHECK_INTERVAL_MINUTES * 60),
            first=15,
            name="cve_monitor",
        )
        app.job_queue.run_repeating(
            scheduled_news_job,
            interval=max(60, settings.NEWS_CHECK_INTERVAL_MINUTES * 60),
            first=30,
            name="news_monitor",
        )
        app.job_queue.run_repeating(
            scheduled_tool_job,
            interval=max(3600, settings.TOOL_POST_INTERVAL_HOURS * 3600),
            first=120,
            name="tool_series",
        )
        app.job_queue.run_repeating(
            scheduled_case_job,
            interval=max(3600, settings.CASE_STUDY_INTERVAL_HOURS * 3600),
            first=180,
            name="case_series",
        )
        app.job_queue.run_repeating(
            scheduled_network_job,
            interval=max(3600, settings.NETWORK_TIP_INTERVAL_HOURS * 3600),
            first=240,
            name="network_series",
        )
        app.job_queue.run_repeating(
            scheduled_mitre_job,
            interval=max(3600, settings.MITRE_INTERVAL_HOURS * 3600),
            first=300,
            name="mitre_series",
        )
        app.job_queue.run_repeating(
            scheduled_quiz_job,
            interval=max(3600, settings.QUIZ_INTERVAL_HOURS * 3600),
            first=360,
            name="quiz_series",
        )

    return app


def main() -> None:
    app = build_application()
    logger.info("Starting CyberSec Sentinel polling...")
    app.run_polling()


if __name__ == "__main__":
    main()
