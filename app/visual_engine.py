"""Visual Engine: Gemini Nano Banana (primary) -> Pollinations.ai -> Pillow fallback."""

from __future__ import annotations

import base64
import io
import re
import textwrap
from typing import Any
from urllib.parse import quote

import arabic_reshaper
import httpx
from bidi.algorithm import get_display
from PIL import Image, ImageDraw, ImageFont

from app.config import settings
from app.models import VulnerabilityAlert

_HF_ROUTER_BASE = "https://router.huggingface.co/hf-inference/models/"
_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
_NANO_BANANA_FALLBACKS = ("gemini-3.1-flash-lite-image", "gemini-3.1-flash-image")
_POLLINATIONS_BASE = "https://image.pollinations.ai/prompt/"

_SEVERITY_COLORS: dict[str, tuple[int, int, int]] = {
    "CRITICAL": (239, 68, 68),
    "HIGH": (249, 115, 22),
    "MEDIUM": (234, 179, 8),
    "LOW": (34, 197, 94),
    "UNKNOWN": (100, 116, 139),
}


_RTL_RE = re.compile(r"[\u0600-\u06FF]")


def _has_rtl(text: str) -> bool:
    return bool(_RTL_RE.search(text or ""))


def _shape_text(text: str) -> str:
    """Reshape and apply BiDi algorithm so Persian/Arabic renders connected & RTL in Pillow."""
    if not text or not _has_rtl(text):
        return text
    return get_display(arabic_reshaper.reshape(text))


def _load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for candidate in ("tahomabd.ttf", "tahoma.ttf", "arialbd.ttf", "arial.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans.ttf"):
        try:
            return ImageFont.truetype(candidate, size=size)
        except OSError:
            continue
    return ImageFont.load_default()


def extract_nano_banana_bytes(data: dict[str, Any]) -> bytes | None:
    """Extract base64 image bytes from a Gemini Interactions API response."""
    for step in data.get("steps") or []:
        if step.get("type") == "model_output":
            for part in step.get("content") or []:
                if part.get("type") == "image" and part.get("data"):
                    try:
                        return base64.b64decode(part["data"])
                    except Exception:
                        continue
    for out in data.get("outputs") or []:
        if out.get("type") == "image" and out.get("data"):
            try:
                return base64.b64decode(out["data"])
            except Exception:
                continue
    return None


async def generate_huggingface_image(prompt: str) -> bytes | None:
    """Generate an AI illustration via Hugging Face Inference Router (FLUX.1-schnell)."""
    token = settings.HF_API_KEY.strip()
    if not token:
        return None

    model_id = settings.HF_IMAGE_MODEL.strip() or "black-forest-labs/FLUX.1-schnell"
    url = f"{_HF_ROUTER_BASE}{model_id}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    payload = {
        "inputs": (prompt or "cybersecurity shield dark illustration")[:400],
        "parameters": {"num_inference_steps": 4, "width": 1024, "height": 576},
    }
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            ctype = (resp.headers.get("content-type") or "").lower()
            if ctype.startswith("image/") and len(resp.content) > 1000:
                return resp.content
    except Exception:
        return None
    return None


async def generate_nano_banana_image(prompt: str) -> bytes | None:
    """Generate a high-quality illustration via Gemini Nano Banana Interactions API."""
    api_key = (settings.GEMINI_IMAGE_KEY or settings.GEMINI_API_KEY).strip()
    if not api_key:
        return None

    models: list[str] = []
    for m in (settings.GEMINI_IMAGE_MODEL, *_NANO_BANANA_FALLBACKS):
        cleaned = (m or "").strip()
        if cleaned and cleaned not in models:
            models.append(cleaned)

    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key,
        "Api-Revision": "2026-05-20",
    }

    async with httpx.AsyncClient(timeout=45.0) as client:
        for model in models:
            payload = {
                "model": model,
                "input": [{"type": "text", "text": prompt[:500]}],
            }
            try:
                resp = await client.post(_INTERACTIONS_URL, headers=headers, json=payload)
                if resp.status_code in (404, 429):
                    continue
                resp.raise_for_status()
                img_bytes = extract_nano_banana_bytes(resp.json())
                if img_bytes and len(img_bytes) > 1000:
                    return img_bytes
            except Exception:
                continue
    return None


def create_cve_alert_card(alert: VulnerabilityAlert) -> bytes:
    """Render a crisp 1024x576 dark security alert card PNG in memory."""
    width, height = 1024, 576
    bg = (11, 16, 32)
    panel = (18, 26, 47)
    accent = _SEVERITY_COLORS.get(alert.severity.upper(), (239, 68, 68))
    white = (241, 245, 249)
    muted = (148, 163, 184)

    img = Image.new("RGB", (width, height), bg)
    draw = ImageDraw.Draw(img)

    draw.rounded_rectangle([32, 32, width - 32, height - 32], radius=20, fill=panel, outline=accent, width=3)
    draw.rectangle([32, 32, 48, height - 32], fill=accent)

    badge_font = _load_font(28)
    title_font = _load_font(48)
    sub_font = _load_font(28)
    body_font = _load_font(24)

    badge_text = f"{alert.severity.upper()}"
    if alert.cvss_score is not None:
        badge_text += f"  |  CVSS {alert.cvss_score}"
    if alert.is_kev:
        badge_text += "  |  CISA KEV ACTIVE EXPLOIT"

    draw.rounded_rectangle([76, 68, 956, 124], radius=10, fill=accent)
    draw.text((96, 80), badge_text, fill=(255, 255, 255), font=badge_font)

    draw.text((76, 155), alert.cve_id, fill=white, font=title_font)

    if alert.vendor_product:
        draw.text((76, 225), f"Target: {alert.vendor_product[:52]}", fill=accent, font=sub_font)

    desc_lines = textwrap.wrap(alert.description or alert.title, width=62)[:5]
    y = 290
    for line in desc_lines:
        draw.text((76, y), line, fill=muted, font=body_font)
        y += 38

    draw.text((76, height - 88), "CyberSec Sentinel  |  Patch & Mitigation Advisory", fill=muted, font=body_font)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def create_news_card_fallback(title: str, source_name: str = "CyberSec News") -> bytes:
    """Render a clean 1024x576 fallback editorial card with proper Persian RTL shaping."""
    width, height = 1024, 576
    bg = (11, 16, 32)
    panel = (18, 26, 47)
    accent = (59, 130, 246)
    white = (241, 245, 249)
    muted = (148, 163, 184)

    img = Image.new("RGB", (width, height), bg)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([32, 32, width - 32, height - 32], radius=20, fill=panel, outline=accent, width=2)

    is_rtl = _has_rtl(title) or _has_rtl(source_name)
    if is_rtl:
        draw.rectangle([width - 48, 32, width - 32, height - 32], fill=accent)
    else:
        draw.rectangle([32, 32, 48, height - 32], fill=accent)

    tag_font = _load_font(24)
    title_font = _load_font(36)

    header_raw = f"{source_name}  |  CYBERSECURITY BRIEF" if is_rtl else f"CYBERSECURITY BRIEF  |  {source_name}"
    if is_rtl:
        draw.text((width - 76, 76), _shape_text(header_raw), fill=accent, font=tag_font, anchor="ra")
    else:
        draw.text((76, 76), header_raw, fill=accent, font=tag_font)

    lines = textwrap.wrap(title or "Cybersecurity Threat Update", width=40)[:5]
    y = 160
    for line in lines:
        if _has_rtl(line):
            draw.text((width - 76, y), _shape_text(line), fill=white, font=title_font, anchor="ra")
        else:
            draw.text((76, y), line, fill=white, font=title_font)
        y += 56

    draw.text((76, height - 84), "CyberSec Sentinel", fill=muted, font=tag_font)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


async def generate_news_image(
    prompt: str,
    fallback_title: str = "",
    source_name: str = "CyberSec News",
) -> bytes:
    """Generate illustration: 1) HuggingFace FLUX -> 2) Nano Banana -> 3) Pollinations -> 4) Pillow."""
    hf_bytes = await generate_huggingface_image(prompt)
    if hf_bytes:
        return hf_bytes

    nano_bytes = await generate_nano_banana_image(prompt)
    if nano_bytes:
        return nano_bytes

    encoded = quote((prompt or "cybersecurity network dark illustration").strip()[:220])
    url = f"{_POLLINATIONS_BASE}{encoded}"
    async with httpx.AsyncClient(timeout=45.0, follow_redirects=True) as client:
        for model in ("flux", "turbo"):
            try:
                resp = await client.get(
                    url,
                    params={"model": model, "width": 1024, "height": 576, "nologo": "true"},
                )
                resp.raise_for_status()
                ctype = (resp.headers.get("content-type") or "").lower()
                if ctype.startswith("image/") and len(resp.content) > 1000:
                    return resp.content
            except Exception:
                continue

    return create_news_card_fallback(fallback_title or prompt, source_name=source_name)
