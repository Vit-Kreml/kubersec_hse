"""Очистка и нормализация логов"""
import re


def clean_basic(text: str) -> str:
    """Базовая очистка текста"""
    # Убираем лишние пробелы и переносы
    text = re.sub(r'\s+', ' ', text).strip()
    # Убираем нечитаемые символы
    text = re.sub(r'[^\x20-\x7E]', '', text)
    return text


def extract_stack_trace_root(log_text: str, max_lines: int = 5) -> str:
    """Извлекает суть из stack trace"""
    lines = log_text.strip().split('\n')
    
    if len(lines) <= max_lines * 2:
        return log_text
        
    head = lines[0]
    tail = lines[-max_lines:]
    
    result = head + " ... [TRUNCATED_STACK] ... " + " ".join(tail)
    return result


def normalize_final(text: str) -> str:
    """Финальная нормализация"""
    text = text.lower().strip()
    text = re.sub(r'\s+', ' ', text)
    return text