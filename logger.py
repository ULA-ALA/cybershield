import json
import time
import os
from datetime import datetime
from collections import deque
from typing import Optional

LOG_DIR      = "logs"
LOG_FILE     = os.path.join(LOG_DIR, "requests.jsonl")
MEMORY_LIMIT = 200

class RequestLogger:
    def __init__(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        self._memory: deque = deque(maxlen=MEMORY_LIMIT)
        self._total_requests   = 0
        self._total_blocked    = 0
        self._total_suspicious = 0

    def log(self, ip: str, method: str, endpoint: str, status_code: int,
            suspicious: bool = False, blocked: bool = False,
            message: str = "", duration_ms: Optional[float] = None) -> dict:
        now = time.time()
        record = {
            "timestamp":   now,
            "datetime":    datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S"),
            "ip":          ip,
            "method":      method,
            "endpoint":    endpoint,
            "status_code": status_code,
            "suspicious":  suspicious,
            "blocked":     blocked,
            "message":     message,
            "duration_ms": round(duration_ms, 2) if duration_ms is not None else None,
        }
        self._total_requests += 1
        if blocked:    self._total_blocked    += 1
        if suspicious: self._total_suspicious += 1
        self._memory.append(record)
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return record

    def get_recent(self, limit: int = 50) -> list:
        records = list(self._memory)
        records.reverse()
        return records[:limit]

    def get_summary(self) -> dict:
        return {
            "total_requests":   self._total_requests,
            "total_blocked":    self._total_blocked,
            "total_suspicious": self._total_suspicious,
        }
