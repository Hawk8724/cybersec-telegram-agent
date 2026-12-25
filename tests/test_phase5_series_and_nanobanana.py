"""Tests for Phase 5: Gemini Nano Banana image generation and all 5 content series."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from app import main as app_main
from app import publisher, visual_engine
from app.content_series import (
    build_case_study_post,
    build_mitre_post,
    build_network_tip_post,
    build_tool_post,
    pick_quiz,
)


def test_extract_nano_banana_bytes() -> None:
    sample_png = b"\x89PNG\r\n\x1a\n" + b"0" * 1200
    payload = {
        "steps": [
            {
                "type": "model_output",
                "content": [
                    {"type": "image", "data": base64.b64encode(sample_png).decode("ascii")}
                ],
            }
        ]
    }
    extracted = visual_engine.extract_nano_banana_bytes(payload)
    assert extracted == sample_png


def test_generate_news_image_prefers_huggingface_then_nano_banana(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_hf = b"\x89PNG\r\n\x1a\n" + b"h" * 1500
    fake_nano = b"\x89PNG\r\n\x1a\n" + b"x" * 1500

    async def fake_hf_fn(_prompt: str):
        return fake_hf

    async def fake_nano_fn(_prompt: str):
        return fake_nano

    monkeypatch.setattr(visual_engine, "generate_huggingface_image", fake_hf_fn)
    monkeypatch.setattr(visual_engine, "generate_nano_banana_image", fake_nano_fn)
    assert asyncio.run(visual_engine.generate_news_image("test prompt")) == fake_hf

    async def empty_hf(_prompt: str):
        return None

    monkeypatch.setattr(visual_engine, "generate_huggingface_image", empty_hf)
    assert asyncio.run(visual_engine.generate_news_image("test prompt")) == fake_nano


def test_all_five_content_series_and_publisher_cycles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = tmp_path / "series.db"
    bot = MagicMock()
    bot.send_photo = AsyncMock()
    bot.send_poll = AsyncMock()

    async def fake_img(*_args, **_kwargs):
        return b"PNGDATA"

    monkeypatch.setattr(publisher, "generate_news_image", fake_img)

    tid, tcap, tprompt, _ = asyncio.run(build_tool_post(db_path=db))
    cid, ccap, cprompt, _ = asyncio.run(build_case_study_post(db_path=db))
    nid, ncap, nprompt, _ = asyncio.run(build_network_tip_post(db_path=db))
    mid, mcap, mprompt, _ = asyncio.run(build_mitre_post(db_path=db))
    quiz = pick_quiz(db_path=db)

    assert tid.startswith("tool:") and len(tcap) <= 1024 and tprompt
    assert cid.startswith("case:") and len(ccap) <= 1024 and cprompt
    assert nid.startswith("net:") and len(ncap) <= 1024 and nprompt
    assert mid.startswith("mitre:") and len(mcap) <= 1024 and mprompt
    assert quiz["id"].startswith("quiz:") and len(quiz["options"]) == 4

    assert asyncio.run(publisher.run_tool_cycle(bot, "-100123", db_path=db)) == 1
    assert asyncio.run(publisher.run_case_study_cycle(bot, "-100123", db_path=db)) == 1
    assert asyncio.run(publisher.run_network_tip_cycle(bot, "-100123", db_path=db)) == 1
    assert asyncio.run(publisher.run_mitre_cycle(bot, "-100123", db_path=db)) == 1
    assert asyncio.run(publisher.run_quiz_cycle(bot, "-100123", db_path=db)) == 1

    assert bot.send_photo.await_count == 4
    assert bot.send_poll.await_count == 1


def test_build_application_registers_all_series_jobs() -> None:
    app = app_main.build_application(token="123456:TESTTOKEN")
    assert app.job_queue is not None
    for job_name in ("cve_monitor", "news_monitor", "tool_series", "case_series", "network_series", "mitre_series", "quiz_series"):
        assert len(app.job_queue.get_jobs_by_name(job_name)) == 1
