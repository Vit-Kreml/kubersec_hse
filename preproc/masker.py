"""Семантическое маскирование логов"""
import re


class K8sMasker:
    """Заменяет динамические данные на статические токены"""
    
    def __init__(self):
        self.patterns = [

            (re.compile(r'system:[a-zA-Z0-9_.:-]+'), '<K8S_USER>'),
            # Timestamps
            (re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?'), '<TIMESTAMP>'),
            
            # Pod Names
            (re.compile(r'\b[a-z0-9]([-a-z0-9]*[a-z0-9])?(-[a-z0-9]+-[a-z0-9]{5,})+\b'), '<POD_NAME>'),
            
            # IP Addresses
            (re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'), '<IP>'),
            
            # UUIDs
            (re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'), '<UUID>'),
            
            # Numbers
            (re.compile(r'\b\d+\b'), '<NUM>'),

            
        ]

    def mask(self, text: str) -> str:
        """Применяет все паттерны маскирования"""
        for pattern, replacement in self.patterns:
            text = pattern.sub(replacement, text)
        return text