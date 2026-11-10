"""Фильтрация шумовых логов"""
import re


# Паттерны шума
NOISE_PATTERNS = [
    re.compile(r'GET /healthz', re.IGNORECASE),
    re.compile(r'GET /ready', re.IGNORECASE),
    re.compile(r'level=info', re.IGNORECASE),
    re.compile(r'level=debug', re.IGNORECASE),
]


def is_noise(log_text: str) -> bool:
    """Проверяет, является ли лог шумовым"""
    for pattern in NOISE_PATTERNS:
        if pattern.search(log_text):
            return True
    return False