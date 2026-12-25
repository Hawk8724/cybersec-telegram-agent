"""Centralized configuration for CyberSec Telegram Agent."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Typed environment settings loaded from .env."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_TARGET_CHAT_ID: str = ""
    TELEGRAM_ADMIN_IDS: str = ""

    TG_API_ID: int | None = None
    TG_API_HASH: str = ""
    TG_SESSION_NAME: str = "cybersec_reader"
    TG_MONITOR_CHANNELS: str = ""

    LLM_PROVIDER: str = "freeai"
    FREEAI_API_KEY: str = ""
    FREEAI_BASE_URL: str = "https://www.freeai.com/api/v1"
    FREEAI_MODEL: str = "auto/coding:free"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-4-hydrogen"
    GEMINI_IMAGE_KEY: str = ""
    GEMINI_IMAGE_MODEL: str = "gemini-nano-banana-2.1"
    HF_API_KEY: str = ""
    HF_IMAGE_MODEL: str = "black-forest-labs/FLUX.1-schnell"

    NVD_API_KEY: str = ""
    MIN_CVSS_SCORE: float = 7.0
    MAX_CVE_AGE_DAYS: int = 30
    MAX_NEWS_AGE_DAYS: int = 7
    TIMEZONE_NAME: str = "Asia/Tehran"
    CVE_CHECK_INTERVAL_MINUTES: int = 30
    NEWS_CHECK_INTERVAL_MINUTES: int = 120
    TOOL_POST_INTERVAL_HOURS: int = 24
    CASE_STUDY_INTERVAL_HOURS: int = 24
    NETWORK_TIP_INTERVAL_HOURS: int = 24
    MITRE_INTERVAL_HOURS: int = 24
    QUIZ_INTERVAL_HOURS: int = 24
    MAX_ITEMS_PER_RUN: int = 3
    DB_PATH: str = "data/cybersec_bot.db"

    @property
    def db_file_path(self) -> Path:
        p = Path(self.DB_PATH)
        return p if p.is_absolute() else (PROJECT_ROOT / p)

    @property
    def admin_ids(self) -> set[int]:
        ids: set[int] = set()
        for part in (self.TELEGRAM_ADMIN_IDS or "").split(","):
            cleaned = part.strip()
            if cleaned.lstrip("-").isdigit():
                ids.add(int(cleaned))
        return ids

    @property
    def monitor_channels(self) -> list[str]:
        return [c.strip() for c in (self.TG_MONITOR_CHANNELS or "").split(",") if c.strip()]

    @property
    def active_llm_provider(self) -> str:
        provider = (self.LLM_PROVIDER or "mock").strip().lower()
        if provider == "freeai" and self.FREEAI_API_KEY.strip():
            return "freeai"
        if provider == "gemini" and self.GEMINI_API_KEY.strip():
            return "gemini"
        return "mock"


settings = Settings()
