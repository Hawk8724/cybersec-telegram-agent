"""Async LLM client supporting FreeAI (primary) and Gemini Interactions API (fallback)."""

from __future__ import annotations

import httpx

from app.config import settings

_GEMINI_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"


async def _call_freeai(system_prompt: str, user_prompt: str) -> str | None:
    api_key = settings.FREEAI_API_KEY.strip()
    if not api_key:
        return None

    url = f"{settings.FREEAI_BASE_URL.rstrip('/')}/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    payload = {
        "model": settings.FREEAI_MODEL.strip() or "auto/coding:free",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.3,
    }
    async with httpx.AsyncClient(timeout=30.0) as client:
        for _attempt in range(2):
            try:
                resp = await client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                choices = data.get("choices") or []
                if choices:
                    text = ((choices[0].get("message") or {}).get("content") or "").strip()
                    if text:
                        return text
            except Exception:
                continue
    return None


async def _call_gemini(system_prompt: str, user_prompt: str) -> str | None:
    api_key = settings.GEMINI_API_KEY.strip()
    if not api_key:
        return None

    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key,
    }
    payload = {
        "model": settings.GEMINI_MODEL.strip() or "gemini-2.5-flash",
        "system_instruction": system_prompt,
        "input": user_prompt,
    }
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(_GEMINI_INTERACTIONS_URL, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
        texts: list[str] = []
        for step in data.get("steps") or []:
            if step.get("type") == "model_output":
                for part in step.get("content") or []:
                    if part.get("type") == "text" and part.get("text"):
                        texts.append(part["text"])
        return "".join(texts).strip() or None
    except Exception:
        return None


async def chat_completion(system_prompt: str, user_prompt: str) -> str | None:
    """Call configured LLM provider with automatic cross-fallback, or None in mock mode."""
    provider = settings.active_llm_provider
    if provider == "freeai":
        res = await _call_freeai(system_prompt, user_prompt)
        return res or await _call_gemini(system_prompt, user_prompt)
    if provider == "gemini":
        res = await _call_gemini(system_prompt, user_prompt)
        return res or await _call_freeai(system_prompt, user_prompt)
    return None
