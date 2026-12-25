"""SQLite persistence for deduplication, run status, and cached channel messages."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.config import settings


def init_db(db_path: Path | None = None) -> Path:
    """Initialize SQLite tables for posted items, channel cache, and bot state."""
    target = Path(db_path) if db_path is not None else settings.db_file_path
    target.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(target))
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS posted_items (
                item_id TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                source_url TEXT DEFAULT '',
                posted_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tg_channel_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                channel TEXT NOT NULL,
                message_id INTEGER NOT NULL,
                text TEXT NOT NULL,
                published_at TEXT NOT NULL,
                UNIQUE(channel, message_id)
            );

            CREATE TABLE IF NOT EXISTS bot_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()
    return target


def is_already_posted(item_id: str, db_path: Path | None = None) -> bool:
    """Return True if an item_id has already been published."""
    target = init_db(db_path)
    conn = sqlite3.connect(str(target))
    try:
        row = conn.execute(
            "SELECT 1 FROM posted_items WHERE item_id = ? LIMIT 1",
            (item_id,),
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def mark_posted(
    item_id: str,
    category: str,
    title: str,
    source_url: str = "",
    db_path: Path | None = None,
) -> None:
    """Record an item_id as published to prevent duplicate posts."""
    target = init_db(db_path)
    now = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(str(target))
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO posted_items (item_id, category, title, source_url, posted_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (item_id, category, title, source_url, now),
        )
        conn.commit()
    finally:
        conn.close()


def count_posted_items(db_path: Path | None = None) -> int:
    """Return total count of published items."""
    target = init_db(db_path)
    conn = sqlite3.connect(str(target))
    try:
        row = conn.execute("SELECT COUNT(*) FROM posted_items").fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def save_channel_message(
    channel: str,
    message_id: int,
    text: str,
    published_at: str,
    db_path: Path | None = None,
) -> None:
    """Cache a Telegram channel message for fast offline/AI search."""
    target = init_db(db_path)
    conn = sqlite3.connect(str(target))
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO tg_channel_messages (channel, message_id, text, published_at)
            VALUES (?, ?, ?, ?)
            """,
            (channel, message_id, text, published_at),
        )
        conn.commit()
    finally:
        conn.close()


def search_cached_channel_messages(
    query: str,
    limit: int = 5,
    db_path: Path | None = None,
) -> list[dict[str, str]]:
    """Search locally cached Telegram channel messages by keyword."""
    cleaned = (query or "").strip()
    if not cleaned:
        return []
    target = init_db(db_path)
    conn = sqlite3.connect(str(target))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT channel, message_id, text, published_at
            FROM tg_channel_messages
            WHERE text LIKE ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (f"%{cleaned}%", max(1, limit)),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def set_bot_state(key: str, value: str, db_path: Path | None = None) -> None:
    """Persist a key-value runtime flag (e.g., paused=true/false)."""
    target = init_db(db_path)
    conn = sqlite3.connect(str(target))
    try:
        conn.execute(
            "INSERT OR REPLACE INTO bot_state (key, value) VALUES (?, ?)",
            (key, value),
        )
        conn.commit()
    finally:
        conn.close()


def get_bot_state(key: str, default: str = "", db_path: Path | None = None) -> str:
    """Read a persisted key-value runtime flag."""
    target = init_db(db_path)
    conn = sqlite3.connect(str(target))
    try:
        row = conn.execute("SELECT value FROM bot_state WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else default
    finally:
        conn.close()
