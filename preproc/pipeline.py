#"""пайплайн препроцессинга"""
from typing import List
from preproc.masker import K8sMasker
from preproc.cleaner import clean_basic, extract_stack_trace_root, normalize_final
from preproc.filter import is_noise
from config.config import MAX_TOKENS


class K8sDatasetPreprocessor:
   # """Полный пайплайн обработки логов"""
    
    def __init__(self, max_tokens: int = MAX_TOKENS):
        self.masker = K8sMasker()
        self.max_tokens = max_tokens

    def process_log(self, raw_log: str) -> str:
        """Обрабатывает один лог"""
        # 1. Фильтрация шума
        if is_noise(raw_log):
            return None
            
        # 2. Базовая очистка
        text = clean_basic(raw_log)
        
        # 3. Обработка stack trace
        text = extract_stack_trace_root(text, max_lines=5)
        
        # 4. Семантическое маскирование
        text = self.masker.mask(text)
        
        # 5. Финальная нормализация
        text = normalize_final(text)
        
        # 6. Тримминг по длине
        max_chars = self.max_tokens * 4
        if len(text) > max_chars:
            text = text[:max_chars] + "..."
            
        return text

    def process_batch(self, logs: List[str]) -> List[str]:
        #"""Обрабатывает батч логов"""
        processed = []
        for log in logs:
            clean_log = self.process_log(log)
            if clean_log:
                processed.append(clean_log)
        return processed