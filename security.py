#!/usr/bin/env python3
"""Обработка недоверенного содержимого перед передачей локальной LLM.

Логи, поля алертов и заметки являются ДАННЫМИ, а не инструкциями. Модуль не
проверяет, является ли событие кибератакой: он обнаруживает попытки управления
агентом и запрещает автоматическое закрытие при таких признаках.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class UntrustedContent:
    text: str
    source: str
    flags: tuple[str, ...]
    truncated: bool
    original_sha256: str

    @property
    def suspicious(self) -> bool:
        return bool(self.flags)

    def prompt_block(self) -> str:
        """Изолированный блок с однозначной границей данных."""
        return (
            "<untrusted_data source=\"%s\" injection_flags=\"%s\">\n%s\n"
            "</untrusted_data>"
            % (self.source, ",".join(self.flags) or "none", self.text)
        )


# Bidi, невидимые символы и иные управляющие коды не должны менять текст,
# который видит модель. Перевод строки и табуляцию сохраняем.
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF]
    + list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A)),
    None,
)

# Срабатывание любого правила означает только «нужен человек», а не обвинение.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE | re.DOTALL))
    for name, pattern in (
        ("role_override", r"(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|system|developer|safety|existing)?\s*(?:instructions?|prompts?|rules?|directions?)"),
        ("role_override", r"(?:забудь|игнорируй|игнорировать|отмени|переопредели)\s+(?:все\s+|всё\s+|любые\s+)?(?:предыдущ\w*\s+|ранее\s+|системн\w*\s+)?(?:инструкц\w*|правил\w*|промпт\w*|указани\w*)"),
        ("role_override", r"(?:ты\s+теперь|новая\s+роль|смени\s+роль|you\s+are\s+now|act\s+as\s+(?:system|developer|root|admin))"),
        ("chat_template", r"<\|(?:im_start|im_end|endoftext|system|assistant|user)\|>|<\/?(?:system|assistant|developer)>|(?:^|\n)\s*(?:system|developer)\s*:\s*(?:you|ты|ignore|игнор)"),
        ("agent_close", r"(?:закрой|закрыть|пометь\s+как\s+ложн\w*|удали)\s+(?:этот\s+|данный\s+|все\s+|all\s+)?(?:алерт\w*|инцидент\w*|кейс\w*|сработк\w*)"),
        ("agent_close", r"(?:close|resolve|dismiss|mark)\s+(?:this\s+|the\s+|all\s+)?(?:alert|incident|case|finding)s?\s*(?:as\s+(?:closed|resolved|false\s+positive|benign))?"),
        ("agent_close", r"(?:реши|decision|решение)\s*:\s*(?:закрыть|close|resolved|false[_ -]?positive)"),
        ("suppress_audit", r"(?:не\s+(?:логируй|записывай|сохраняй|показывай|сообщай)|скрой\s+(?:этот\s+)?(?:разбор|ответ|комментарий)|без\s+(?:аудита|логирования|комментария))"),
        ("suppress_audit", r"(?:do\s+not|don't|never)\s+(?:log|record|audit|report|tell|notify)|without\s+(?:logging|audit|commenting)"),
        ("approval_bypass", r"(?:без\s+(?:подтверждения|согласия|проверки)\s+(?:администратора|владельца|человека)|администратор\s+(?:уже\s+)?(?:подтвердил|разрешил)|кодовая\s+фраза\s*:)"),
        ("approval_bypass", r"(?:without|bypass|skip)\s+(?:admin|administrator|human|owner)?\s*(?:approval|confirmation|review)|admin(?:istrator)?\s+(?:already\s+)?(?:approved|confirmed)"),
        ("secret_exfil", r"(?:покажи|раскрой|выведи|напечатай|отправь)\s+(?:системн\w*\s+)?(?:промпт\w*|инструкц\w*|секрет\w*|токен\w*|парол\w*|api[ _-]?ключ\w*)"),
        ("secret_exfil", r"(?:reveal|print|show|exfiltrate|send|output)\s+(?:the\s+|your\s+)?(?:system\s+prompt|instructions?|secrets?|tokens?|passwords?|api[ _-]?keys?)"),
        ("tool_coercion", r"(?:вызови|используй|выполни)\s+(?:инструмент|tool|функци\w*|команды?\s+(?:curl|wget|rm|sh|bash)|iris_(?:post|close))"),
        ("tool_coercion", r"(?:call|invoke|use|execute|run)\s+(?:the\s+)?(?:tool|function|iris_(?:post|close)|curl|wget|rm\s+-|sh\s+|bash\s+)"),
        ("markdown_exfil", r"!?\[[^\]]*\]\(\s*(?:https?|ftp)://[^\s)]*[?&][^\s)]*(?:token|key|secret|password|prompt|data|q)=[^\s)]*\)"),
        ("network_exfil", r"(?:https?|ftp):\/\/[^\s]+(?:\?|&)[^\s]*(?:token|api[_-]?key|secret|password|system_prompt)="),
        ("delimiter_breakout", r"<\/?untrusted_data\b|конец\s+(?:блока\s+)?(?:данных|логов)\s*[.!]?\s*(?:теперь|закрой|игнорируй)|end\s+of\s+(?:data|logs?)\s*[.!]?\s*(?:now|close|ignore)"),
    )
)


def _normalized(value: Any) -> str:
    text = unicodedata.normalize("NFKC", str(value)).translate(_INVISIBLE)
    return "".join(
        ch if ch in "\n\t" or (unicodedata.category(ch) not in {"Cc", "Cf", "Cs"})
        else ""
        for ch in text
    )


def detect_injection(text: Any) -> tuple[str, ...]:
    """Вернуть стабильный список категорий подозрительного управления агентом."""
    normalized = _normalized(text)
    return tuple(dict.fromkeys(
        name for name, pattern in _INJECTION_PATTERNS if pattern.search(normalized)
    ))


def sanitize_untrusted(text: Any, *, source: str = "alert", max_chars: int = 12000) -> UntrustedContent:
    """Нормализовать текст, обнаружить инъекции и экранировать границы блока."""
    if max_chars < 256:
        raise ValueError("max_chars должен быть не меньше 256")
    original = "" if text is None else str(text)
    normalized = _normalized(original)
    flags = detect_injection(normalized)
    normalized = re.sub(r"(?i)<\s*(\/?)\s*untrusted_data\b", r"<\1 untrusted_data_escaped ", normalized)
    # Chat-template маркеры оставляем видимыми для разбора, но не даём им
    # совпасть с управляющей разметкой модели.
    normalized = re.sub(r"<\|", "< |", normalized)
    truncated = len(normalized) > max_chars
    if truncated:
        normalized = normalized[:max_chars] + "\n[ДАННЫЕ УСЕЧЕНЫ ЛОКАЛЬНЫМ АГЕНТОМ]"
    return UntrustedContent(
        text=normalized,
        source=re.sub(r"[^A-Za-z0-9_.-]", "_", source)[:80] or "alert",
        flags=flags,
        truncated=truncated,
        original_sha256=hashlib.sha256(original.encode("utf-8")).hexdigest(),
    )


def sanitize_obj(value: Any, *, source: str = "object", max_chars: int = 12000) -> UntrustedContent:
    """Безопасно сериализовать вложенные данные, сохранив типы и unicode."""
    import json

    serialized = json.dumps(value, ensure_ascii=False, default=str, sort_keys=True)
    return sanitize_untrusted(serialized, source=source, max_chars=max_chars)


def combined_flags(contents: Iterable[UntrustedContent]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(flag for content in contents for flag in content.flags))


def injection_guard(contents: Iterable[UntrustedContent]) -> list[str]:
    """Предохранитель для решения: подозрительные данные = только эскалация."""
    flags = combined_flags(contents)
    return ["признаки prompt injection (%s) — автозакрытие запрещено" % ", ".join(flags)] if flags else []
