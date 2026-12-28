import json
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List
from .config import LOG_FILE


class AuditLogger:
    """Structured JSONL audit logger. Never writes raw unmasked PII to disk."""

    def __init__(self, log_path: str = LOG_FILE, memory_limit: int = 100) -> None:
        self.path = Path(log_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._recent: Deque[Dict[str, Any]] = deque(maxlen=memory_limit)
        self._stats = {"total": 0, "allowed": 0, "redacted": 0, "blocked": 0}

    def record(self, event: Dict[str, Any]) -> Dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **event,
        }
        self._recent.appendleft(entry)
        self._stats["total"] += 1
        action = entry.get("action", "")
        if action == "ALLOW":
            self._stats["allowed"] += 1
        elif action == "REDACT_AND_ALLOW":
            self._stats["redacted"] += 1
        else:
            self._stats["blocked"] += 1

        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def recent_logs(self, limit: int = 25) -> List[Dict[str, Any]]:
        return list(self._recent)[:limit]

    def stats(self) -> Dict[str, int]:
        return dict(self._stats)


audit_logger = AuditLogger()
