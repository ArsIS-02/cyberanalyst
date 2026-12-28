#!/usr/bin/env python3
"""Append-only JSONL-аудит с SHA-256 цепочкой и маскированием секретов.

Цепочка делает изменение и удаление промежуточных записей обнаружимыми
(tamper-evident), но не заменяет внешнее подписывание последнего хеша.
"""
from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import threading
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
_SENSITIVE_KEYS = re.compile(r"(?:token|secret|password|passwd|api[_-]?key|authorization|credentials|private[_-]?key|access[_-]?key)", re.I)
_SECRET_TEXT = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret|authorization|credentials)"
    r"\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]{4,})|"
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)


def redact(value: Any, key: str = "") -> Any:
    """Рекурсивно удалить секреты до сериализации и хеширования."""
    if _SENSITIVE_KEYS.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        def replacement(match: re.Match[str]) -> str:
            text = match.group(0)
            if text.lower().startswith("bearer "):
                return "Bearer [REDACTED]"
            if text.startswith("-----BEGIN"):
                return "[REDACTED PRIVATE KEY]"
            return re.sub(r"([:=]\s*).*$", r"\1[REDACTED]", text)
        return _SECRET_TEXT.sub(replacement, value)
    return value


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def event_digest(event: dict[str, Any]) -> str:
    body = {k: v for k, v in event.items() if k != "event_hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


class AuditLogger:
    def __init__(self, path: str | os.PathLike[str], actor: str = "cyberanalyst"):
        self.path = Path(path)
        self.actor = actor
        self._thread_lock = threading.Lock()

    @staticmethod
    def _last_event(handle) -> dict[str, Any] | None:
        handle.seek(0)
        last = None
        for raw in handle:
            if raw.strip():
                last = json.loads(raw)
        return last

    def record(self, action: str, details: Any = None, *, success: bool = True,
               duration_ms: float | None = None, event_time: str | None = None) -> dict[str, Any]:
        """Атомарно дописать событие; sequence и prev_hash читаются под блокировкой."""
        if not action or not str(action).strip():
            raise ValueError("action не должен быть пустым")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._thread_lock, self.path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            last = self._last_event(handle)
            event = {
                "sequence": (last.get("sequence", 0) if last else 0) + 1,
                "timestamp": event_time or dt.datetime.now(dt.timezone.utc).isoformat(),
                "actor": redact(str(self.actor)),
                "action": redact(str(action)),
                "details": redact(details if details is not None else {}),
                "success": bool(success),
                "duration_ms": round(float(duration_ms), 3) if duration_ms is not None else None,
                "prev_hash": last.get("event_hash", GENESIS_HASH) if last else GENESIS_HASH,
            }
            event["event_hash"] = event_digest(event)
            handle.seek(0, os.SEEK_END)
            handle.write(canonical_json(event) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return event


def read_events(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Прочитать журнал; повреждённая строка не игнорируется."""
    events = []
    with open(path, encoding="utf-8") as handle:
        for line_number, raw in enumerate(handle, 1):
            if not raw.strip():
                raise ValueError(f"пустая строка аудита: {line_number}")
            try:
                event = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"повреждённая строка аудита {line_number}: {exc}") from exc
            if not isinstance(event, dict):
                raise ValueError(f"строка аудита {line_number} не является объектом")
            events.append(event)
    return events


def verify_chain(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Проверить sequence, prev_hash и hash каждого события."""
    errors: list[str] = []
    try:
        events = read_events(path)
    except (OSError, ValueError) as exc:
        return {"valid": False, "events": 0, "errors": [str(exc)], "last_hash": None}
    previous = GENESIS_HASH
    for index, event in enumerate(events, 1):
        expected_sequence = index
        if event.get("sequence") != expected_sequence:
            errors.append(f"строка {index}: sequence={event.get('sequence')!r}, ожидался {expected_sequence}")
        if event.get("prev_hash") != previous:
            errors.append(f"строка {index}: нарушена связь prev_hash")
        stored = event.get("event_hash")
        if not isinstance(stored, str) or not re.fullmatch(r"[0-9a-f]{64}", stored):
            errors.append(f"строка {index}: некорректный event_hash")
        else:
            calculated = event_digest(event)
            if stored != calculated:
                errors.append(f"строка {index}: event_hash не совпадает")
        previous = stored if isinstance(stored, str) else "invalid"
    return {"valid": not errors, "events": len(events), "errors": errors,
            "last_hash": events[-1].get("event_hash") if events else GENESIS_HASH}
