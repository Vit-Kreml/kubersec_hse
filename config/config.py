"""Конфигурация проекта"""
from pathlib import Path

# Пути
BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = DATA_DIR / "models"

# Модель
ENCODER_NAME = "sentence-transformers/all-MiniLM-L6-v2"
MAX_TOKENS = 256
BATCH_SIZE = 64

# Классификация
CLASSES = [
    "NORMAL",
    "OOM_KILLED",
    "CRASH_LOOP",
    "IMAGE_PULL_ERROR",
    "CONFIG_ERROR",
    "NETWORK_ERROR",
    "SCHEDULING_ERROR",
    "RBAC_ERROR",
    "PROBE_FAILED",
    "UNKNOWN"
]

NUM_CLASSES = len(CLASSES)
CONFIDENCE_THRESHOLD = 0.6

# Обучение
LEARNING_RATE = 1e-3
NUM_EPOCHS = 30
PATIENCE = 5

# Severity mapping
SEVERITY_MAP = {
    "NORMAL": "info",
    "OOM_KILLED": "critical",
    "CRASH_LOOP": "critical",
    "IMAGE_PULL_ERROR": "warning",
    "CONFIG_ERROR": "warning",
    "NETWORK_ERROR": "warning",
    "SCHEDULING_ERROR": "warning",
    "RBAC_ERROR": "warning",
    "PROBE_FAILED": "warning",
    "UNKNOWN": "warning"
}