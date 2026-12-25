# CyberSec Sentinel — AI Cybersecurity News & Vulnerability Telegram Agent

Automated Telegram Bot + AI Research Agent that monitors **CISA KEV**, **NIST NVD API 2.0** (`CVSS >= 7.0`), **The Hacker News**, **BleepingComputer**, and optional **Telegram MTProto** channels, translates/summarizes alerts into Persian with remediation steps, generates visual cards (`Pillow` + `Pollinations.ai`), and publishes them to your group without duplicates.

## Features

- **Threat & News Collectors (`app/collectors/`)**: Async `CISA KEV`, `NVD API 2.0` (CVSS v4.0 / v3.1), and RSS feeds.
- **AI Editor (`app/ai_editor.py`)**: Persian summarization, concrete Patch/Mitigation steps, strict HTML escaping, and `sendPhoto` 1024-char caption safety.
- **Visual Engine (`app/visual_engine.py`)**: High-contrast `Pillow` CVE Alert Cards + free `Pollinations.ai` illustrations for news.
- **Personal AI Agent (`app/research_agent.py`)**: `/ask <question>` combines NVD CVE lookups, DuckDuckGo web search, and cached Telegram channel messages.
- **Optional MTProto Reader (`app/mtproto_reader.py`)**: Automatically activates when `TG_API_ID` and `TG_API_HASH` are configured in `.env`.
- **SQLite Deduplication (`app/storage.py`)**: Prevents duplicate posts and persists `/pause` / `/resume` state.

## Bot Commands

- `/chatid` — Print the current group/chat ID to set `TELEGRAM_TARGET_CHAT_ID` in `.env`
- `/latest` — Manually trigger an immediate CVE + News check
- `/cve <CVE-ID>` — Lookup a specific CVE and generate its alert card
- `/ask <question>` — Ask the AI CyberSec research agent
- `/tgsearch <keyword>` — Search monitored Telegram channels
- `/status` | `/pause` | `/resume`

## Run Locally

```bash
.\.venv\Scripts\python.exe -m app.main
```

## Run Tests

```bash
.\.venv\Scripts\python.exe -m pytest -v
```
