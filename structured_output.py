#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Строгая JSON-схема вердикта модели и fail-closed разбор.

Контракт ответа модели — ровно один JSON-объект по VERDICT_SCHEMA:
ни одного байта текста вокруг. Невалидный ответ НЕ угадывается и НЕ
нормализуется: parse_verdict_json возвращает None, вызывающая сторона
обязана безопасно эскалировать разбор. Преобразование json_to_draft
сохраняет прежний текстовый формат вердикта, поэтому история, аудит,
комментарии IRIS и детерминированные предохранители (parse_classification,
parse_decision, decision_guard) продолжают работать без изменений.
"""
import json

from classification import ALL_CLASSES

# Решения — те же маркеры, что принимает parse_decision в triage.py.
DECISIONS = ["ЗАКРЫТЬ", "ЭСКАЛАЦИЯ", "ИНЦИДЕНТ"]

VERDICT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["protocol", "classification", "threat", "incident",
                 "user_violation", "decision", "reason"],
    "properties": {
        "protocol": {"type": "string", "minLength": 1, "maxLength": 4000},
        "classification": {"type": "string", "enum": sorted(ALL_CLASSES)},
        "threat": {"type": "string", "minLength": 1, "maxLength": 500},
        "incident": {"type": "string", "minLength": 1, "maxLength": 500},
        "user_violation": {"type": "string", "minLength": 1, "maxLength": 500},
        "decision": {"type": "string", "enum": DECISIONS},
        "reason": {"type": "string", "minLength": 1, "maxLength": 1000},
    },
}

_REQUIRED = tuple(VERDICT_SCHEMA["required"])
_PROPERTIES = VERDICT_SCHEMA["properties"]


def parse_verdict_json(raw):
    """Вернуть dict, строго соответствующий схеме, или None. Fail-closed.

    Принимается только один JSON-объект с ровно требуемым набором полей:
    лишнее поле, пропущенное поле, неверный enum, не-строка или выход за
    пределы длины — всё отклоняется без попыток «починить» ответ модели.
    """
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    if set(value.keys()) != set(_REQUIRED):
        return None
    for key, spec in _PROPERTIES.items():
        item = value[key]
        if not isinstance(item, str):
            return None
        min_length = spec.get("minLength")
        max_length = spec.get("maxLength")
        if min_length is not None and len(item) < min_length:
            return None
        if max_length is not None and len(item) > max_length:
            return None
        if "enum" in spec and item not in spec["enum"]:
            return None
    return value


def json_to_draft(verdict):
    """Преобразовать валидированный JSON-вердикт в прежний текстовый draft.

    Формат совместим с parse_classification и parse_decision: протокол,
    одна строка КЛАССИФИКАЦИЯ, три оценки и строка РЕШЕНИЕ в конце.
    """
    decision = verdict["decision"]
    if decision == "ЗАКРЫТЬ":
        marker = "РЕШЕНИЕ: ЗАКРЫТЬ"
    else:
        marker = f"РЕШЕНИЕ: {decision} — {verdict['reason']}"
    return (
        verdict["protocol"].strip() + "\n"
        f"КЛАССИФИКАЦИЯ: {verdict['classification']}\n"
        f"угроза: {verdict['threat']}\n"
        f"инцидент: {verdict['incident']}\n"
        f"нарушение пользователя: {verdict['user_violation']}\n"
        + marker
    )
