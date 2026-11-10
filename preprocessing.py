
# Архитектура пайплайна препроцессинга
# Фильтрация шума (Noise Filtering): Отсеиваем заведомо бесполезные логи (healthchecks, debug).
# Нормализация и Очистка (Cleaning): Убираем переносы строк, лишние пробелы, спецсимволы.
# Семантическое маскирование (Semantic Masking): Замена динамических переменных (IP, PodID, UUID) на статические токены. Это главное для MiniLM.
# Обработка Stack Traces: Умное обрезание длинных трассировок стека.
# Парсинг событий (Events Parsing): Специфичная обработка JSON-событий K8s.
# Токенизация и Тримминг: Подготовка под лимиты токенов MiniLM.

# Сырой лог (1000 строк Java exception)
#     ↓
# [1. Фильтрация шума] → Если это healthcheck → ВЫБРОСИТЬ
#     ↓
# [2. Базовая очистка] → Убираем переносы, спецсимволы
#     ↓
# [3. Stack Trace] → Извлекаем первые + последние 5 строк → 10 строк
#     ↓
# [4. Маскирование] → Заменяем IP, PodID, UUID на токены
#     ↓
# [5. Финальная нормализация] → Lower case, trim
#     ↓
# [6. Тримминг] → Обрезаем до 256 токенов
#     ↓
# Готовый текст для MiniLM (1 строка, ~200 токенов)


# import re
# import pandas as pd

# def clean_k8s_log(log_text: str) -> str:
#     # Убираем таймстемпы
#     log_text = re.sub(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s]*', '', log_text)
#     # Маскируем IP-адреса и ID подов (заменяем на спецтокены)
#     log_text = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', '<IP>', log_text)
#     log_text = re.sub(r'[a-z0-9](-[a-z0-9])*-[a-z0-9]{5,}', '<POD_ID>', log_text)
#     # Убираем лишние пробелы и приводим к нижнему регистру
#     log_text = re.sub(r'\s+', ' ', log_text).strip().lower()
#     return log_text

# Пример загрузки данных (предположим, вы выгрузили их в CSV)
# df = pd.read_csv('k8s_logs.csv')
# df['clean_log'] = df['raw_log'].apply(clean_k8s_log)



# from kubernetes import client, config
# import pandas as pd

# def preprocess_k8s_status():
#     config.load_in_cluster_config() if in_cluster else config.load_kube_config()
#     api_instance = client.CoreV1Api()

#     # Получение списка узлов
#     response = api_instance.list_node()
#     nodes_df = pd.DataFrame([(node.metadata.name, node.status.phase) for node in response.items],
#                            columns=['Node', 'Status'])

#     # Фильтрация по состоянию Running
#     running_nodes = nodes_df[nodes_df['Status'] == 'Running']
#     print("Узлы в рабочем состоянии:")
#     print(running_nodes)

#     # Агрегация: подсчёт по статусу
#     status_counts = nodes_df['Status'].value_counts()
#     print("\пРаспределение статусов узлов:")
#     print(status_counts)

#     # Сохранение в CSV
#     nodes_df.to_csv('k8s_nodes_status.csv', index=False)

# if __name__ == '__main__':
#     preprocess_k8s_status()

import re
from typing import List



# 1. Nouse patterns
# Стоп-слова и паттерны, которые нужно игнорировать на этапе датасета
NOISE_PATTERNS = [
        re.compile(r'GET /healthz', re.IGNORECASE),
        re.compile(r'GET /ready', re.IGNORECASE),
        re.compile(r'level=info', re.IGNORECASE), # Оставляем только warnings/errors
        re.compile(r'level=debug', re.IGNORECASE),
    ]

def is_noise(log_text: str) -> bool:
        for pattern in NOISE_PATTERNS:
            if pattern.search(log_text):
                return True
        return False

# 2.Basic Cleaning

# 3. Обработка Stack Traces

def extract_stack_trace_root(log_text: str, max_lines: int = 5) -> str:
        """
        Извлекает суть из stack trace.
        Оставляем первую строку (где тип ошибки) и последние N строк (где причина).
        """
        lines = log_text.strip().split('\n')
    
    # Если лог короткий, возвращаем как есть
        if len(lines) <= max_lines * 2:
            return log_text
        
    # Берем первую строку (например, "java.lang.NullPointerException: ...")
        head = lines[0]
    
    # Берем последние N строк (где "Caused by: ...")
        tail = lines[-max_lines:]
    
    # Склеиваем, добавляя маркер, что мы вырезали середину
        result = head + " ... [TRUNCATED_STACK] ... " + " ".join(tail)
        return result

# 4. Cемантика
class K8sMasker:
    def __init__(self):
        # Компилируем regex для ускорения
        self.patterns = [
            # 1. Timestamps (ISO 8601, стандарт K8s)
            (re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?'), '<TIMESTAMP>'),
            
            # 2. Pod Names (формат: deployment-replicaset-podhash, например nginx-7d4f9b8c-x9z2y)
            (re.compile(r'\b[a-z0-9]([-a-z0-9]*[a-z0-9])?(-[a-z0-9]+-[a-z0-9]{5,})+\b'), '<POD_NAME>'),
            
            # 3. IP Addresses (IPv4)
            (re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'), '<IP>'),
            
            # 4. UUIDs и Trace IDs (hex strings)
            (re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'), '<UUID>'),
            (re.compile(r'\b[0-9a-fA-F]{16,}\b'), '<TRACE_ID>'),
            
            # 5. MAC Addresses
            (re.compile(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}'), '<MAC>'),
            
            # 6. Numbers (Опционально: большие числа маскируем, маленькие оставляем. 
            # Для MiniLM лучше маскировать все числа, чтобы модель не училась на конкретных значениях)
            (re.compile(r'\b\d+\b'), '<NUM>'),
            
            # 7. File paths (часто встречаются в Java/Python логах внутри подов)
            (re.compile(r'(/[a-zA-Z0-9_.-]+)+'), '<PATH>'),
        ]

    def mask(self, text: str) -> str:
        for pattern, replacement in self.patterns:
            text = pattern.sub(replacement, text)
        return text

# 5. Финальная нормализация

class K8sDatasetPreprocessor:
    def __init__(self, max_tokens: int = 256):
        self.masker = K8sMasker()
        self.max_tokens = max_tokens

    def process_log(self, raw_log: str) -> str:
        # 1. ФИЛЬТРАЦИЯ ШУМА (самое первое!)
        if is_noise(raw_log):
            return None  # Выбрасываем сразу
            
        # 2. БАЗОВАЯ ОЧИСТКА
        text = re.sub(r'\s+', ' ', raw_log).strip()
        text = re.sub(r'[^\x20-\x7E]', '', text)  # Только ASCII
        
        # 3. ОБРАБОТКА STACK TRACE
        text = extract_stack_trace_root(text, max_lines=5)
        
        # 4. СЕМАНТИЧЕСКОЕ МАСКИРОВАНИЕ (главный этап)
        text = self.masker.mask(text)
        
        # 5. ФИНАЛЬНАЯ НОРМАЛИЗАЦИЯ
        text = text.lower().strip()
        text = re.sub(r'\s+', ' ', text)
        
        # 6. ТРИММИНГ ПО ДЛИНЕ
        max_chars = self.max_tokens * 4
        if len(text) > max_chars:
            text = text[:max_chars] + "..."
            
        return text