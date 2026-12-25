"""Optional Telegram MTProto (Telethon) reader for monitoring & searching channels."""

from __future__ import annotations

from pathlib import Path

from app.config import settings
from app.storage import save_channel_message, search_cached_channel_messages


def is_mtproto_configured() -> bool:
    """Return True when TG_API_ID and TG_API_HASH are configured."""
    return bool(settings.TG_API_ID and settings.TG_API_HASH.strip())


async def sync_monitored_channels(
    limit_per_channel: int = 10,
    db_path: Path | None = None,
) -> int:
    """Fetch recent messages from configured Telegram channels when MTProto is enabled."""
    if not is_mtproto_configured() or not settings.monitor_channels:
        return 0

    try:
        from telethon import TelegramClient
    except ImportError:
        return 0

    saved = 0
    client = TelegramClient(
        settings.TG_SESSION_NAME,
        int(settings.TG_API_ID),  # type: ignore[arg-type]
        settings.TG_API_HASH.strip(),
    )
    try:
        await client.connect()
        if not await client.is_user_authorized():
            return 0
        for channel in settings.monitor_channels:
            async for msg in client.iter_messages(channel, limit=limit_per_channel):
                text = (msg.message or "").strip()
                if not text:
                    continue
                published_at = msg.date.isoformat() if msg.date else ""
                save_channel_message(channel, int(msg.id), text, published_at, db_path=db_path)
                saved += 1
    except Exception:
        return saved
    finally:
        await client.disconnect()
    return saved


async def search_telegram_channels(
    query: str,
    limit: int = 5,
    db_path: Path | None = None,
) -> list[dict[str, str]]:
    """Sync (if MTProto configured) and search cached Telegram channel messages."""
    if is_mtproto_configured():
        await sync_monitored_channels(limit_per_channel=15, db_path=db_path)
    return search_cached_channel_messages(query, limit=limit, db_path=db_path)
