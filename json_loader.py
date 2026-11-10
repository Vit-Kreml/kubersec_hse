"""Загрузчик и экстрактор текста из JSON логов"""
import json
import os
from typing import List, Dict, Any, Optional


def extract_text_from_json_obj(obj: Dict[str, Any]) -> Optional[str]:
    """
    Извлекает читаемый текст из словаря JSON.
    Поддерживает обычные логи и Kubernetes Audit Logs.
    """
    # 1. Стандартные поля для обычных логов приложений/контейнеров
    for key in ["log", "message", "msg", "text"]:
        if key in obj and isinstance(obj[key], str):
            return obj[key].strip()

    # 2. Специальная обработка для Kubernetes Audit Logs
    if obj.get("apiVersion") == "audit.k8s.io/v1" and obj.get("kind") == "Event":
        
        verb = obj.get("verb", "unknown")
      
        code = obj.get("responseStatus", {}).get("code", 0)
        reason = obj.get("responseStatus", {}).get("reason", "")


        if code == 200 and verb in ["watch", "get", "list"]:
            return None  # Возвращаем None, чтобы этот лог был проигнорирован
        resource = obj.get("objectRef", {}).get("resource", "unknown_resource")
        user = obj.get("user", {}).get("username", "unknown_user")
        # Синтезируем понятное предложение для MiniLM
        return f"user '{user}' tried to {verb} {resource}. response code: {code} {reason}".strip()

    # 3. Fallback: если формат неизвестен, просто берем все строковые значения
    # или возвращаем пустую строку, чтобы она отфильтровалась позже
    text_parts = [str(v) for k, v in obj.items() if isinstance(v, str) and len(str(v)) > 10]
    if text_parts:
        return " ".join(text_parts)
    
    return ""


def load_logs_from_file(filepath: str) -> List[str]:
    """
    Читает JSON или JSONL файл и возвращает плоский список сырых строк логов.
    """
    raw_logs = []

    if not os.path.exists(filepath):
        print(f"⚠️ Файл '{filepath}' не найден.")
        return raw_logs

    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read().strip()

    if not content:
        return raw_logs

    # Определяем формат: JSON массив [...] или JSONL (строка за строкой)
    if content.startswith('['):
        try:
            data_list = json.loads(content)
            for item in data_list:
                text = extract_text_from_json_obj(item)
                if text:
                    raw_logs.append(text)
        except json.JSONDecodeError as e:
            print(f"❌ Ошибка парсинга JSON массива: {e}")
    else:
        # Пробуем читать построчно (JSONL)
        for line in content.split('\n'):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                text = extract_text_from_json_obj(obj)
                if text:
                    raw_logs.append(text)
            except json.JSONDecodeError:
                # Если строка не JSON, считаем, что это просто сырой текст
                raw_logs.append(line)

    return raw_logs