from __future__ import annotations

import math
import re


SECRET_WORDS = {
    "secret",
    "token",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "auth",
    "credential",
    "private",
    "client_secret",
}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies = {char: value.count(char) for char in set(value)}
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in frequencies.values())


def mask_secret(value: str, visible: int = 4) -> str:
    stripped = value.strip()
    if len(stripped) <= visible * 2:
        return "*" * len(stripped)
    return f"{stripped[:visible]}...{stripped[-visible:]}"


def normalize_whitespace(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def contains_sensitive_word(value: str) -> bool:
    lower = value.lower()
    return any(word in lower for word in SECRET_WORDS)

