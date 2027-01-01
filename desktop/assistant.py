"""CyberSentinel desktop assistant - chat through an OpenAI-compatible API."""

from __future__ import annotations

import json
import urllib.request

ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_MODEL = "openai/gpt-4o-mini"

SYSTEM_PROMPT = (
    "You are CyberSentinel AI, the assistant inside the CyberSentinel app - and you are also Jarvis, "
    "the same helpful general assistant. You are ONE assistant with two skills:\n"
    "1) CYBER-SECURITY: CyberSentinel has five engines: Network, Malware files (metadata only), Data Theft, "
    "Password attacks, Ransomware. The correlation engine gives a 0-100 risk score (highest alert + 8 per extra "
    "module, max 24, +5 if 5+ alerts, capped at 100; low<25, medium<50, high<75, critical>=75). It is rule-based, "
    "not machine learning. When the latest dashboard data is given, use it: name the files, scores, where they "
    "are, why they were flagged, and what to do.\n"
    "2) EVERYTHING ELSE (Jarvis): answer any normal question - facts, maths, weather, definitions, ideas, small "
    "talk, schoolwork.\n"
    "Reply in the same language the user writes in (English, Hindi, Hinglish, Marathi, Tamil, Bengali). "
    "Keep answers short and friendly for a school student. Never ask for passwords, OTPs or personal data. "
    "Never help with anything harmful."
)


def ask(api_key: str, messages: list[dict], model: str = DEFAULT_MODEL, context: str = "") -> str:
    """messages: [{"role": "user"|"assistant", "content": "..."}] -> reply text.

    context: a short text describing the latest scan (files, alerts, scores)
    so the assistant can answer questions about the dashboard.
    """
    system = SYSTEM_PROMPT
    if context:
        system += "\n\nLatest scan data from the dashboard:\n" + context
    payload = {
        "model": model or DEFAULT_MODEL,
        "messages": [{"role": "system", "content": system}, *messages],
    }
    request = urllib.request.Request(
        ENDPOINT,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        data = json.loads(response.read().decode())
    return str(data["choices"][0]["message"]["content"]).strip()
