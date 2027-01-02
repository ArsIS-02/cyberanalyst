#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Каноническая классификация событий и безопасная проверка решения модели."""
import re

FALSE_POSITIVE = "ложноположительное срабатывание"
LEGITIMATE = "легитимная активность"
OPERATIONAL = "операционный фон"
TEST = "тестовая активность"
OUTDATED = "неактуальная информация"
BAD_CORRELATION = "некорректная корреляция"
BLOCKED_ATTACK = "отражённая атака"
SUSPICIOUS = "подозрительная активность"
TRUE_POSITIVE = "истинноположительное срабатывание"
REAL_INCIDENT = "реальный инцидент"
INSUFFICIENT = "недостаточно данных"

CLOSEABLE_CLASSES = {
    FALSE_POSITIVE,
    LEGITIMATE,
    OPERATIONAL,
    TEST,
    OUTDATED,
    BAD_CORRELATION,
}
ESCALATION_CLASSES = {
    BLOCKED_ATTACK,
    SUSPICIOUS,
    TRUE_POSITIVE,
    INSUFFICIENT,
}
INCIDENT_CLASSES = {REAL_INCIDENT}
ALL_CLASSES = CLOSEABLE_CLASSES | ESCALATION_CLASSES | INCIDENT_CLASSES
# Соответствие закрываемых классов кодам alert_resolution_status_id в IRIS:
# 1 = False Positive, 4 = Not Applicable, 6 = Legitimate.
# Неизвестный/не закрываемый класс оставляет безопасное значение по умолчанию 6.
CLASS_TO_RESOLUTION_ID = {
    FALSE_POSITIVE: 1,
    BAD_CORRELATION: 1,
    OUTDATED: 4,
    LEGITIMATE: 6,
    OPERATIONAL: 6,
    TEST: 6,
}


def resolution_for_class(event_class):
    """Вернуть код резолюции IRIS для канонического закрываемого класса (по умолчанию 6)."""
    return CLASS_TO_RESOLUTION_ID.get(event_class, 6)

CLASSIFICATION_LINE = "КЛАССИФИКАЦИЯ: <" + " | ".join(sorted(ALL_CLASSES)) + ">"


def parse_classification(draft):
    """Вернуть канонический класс из ответа модели или None.

    Принимается только одна точная строка. Неизвестная или повторная метка не
    угадывается: вызывающая сторона обязана безопасно эскалировать разбор.
    """
    cleaned = (draft or "").replace("*", "").replace("#", "").replace("`", "")
    matches = re.findall(r"^\s*КЛАССИФИКАЦИЯ\s*:\s*(.+?)\s*$", cleaned, re.I | re.M)
    if len(matches) != 1:
        return None
    value = matches[0].strip().casefold()
    for label in ALL_CLASSES:
        if value == label.casefold():
            return label
    return None


def decision_guard(decision, event_class):
    """Проверить согласованность решения и класса; вернуть причину запрета.

    Пустая строка означает согласованное решение. Любая неопределённость
    запрещает закрытие. Маркер ИНЦИДЕНТ допустим только для реального
    инцидента; при сомнительном сочетании вызывающая сторона эскалирует.
    """
    if decision == "incident":
        if event_class in INCIDENT_CLASSES:
            return ""
        return "маркер ИНЦИДЕНТ не подтверждён классом «реальный инцидент»"
    if decision == "close":
        if event_class is None:
            return "класс события отсутствует или не распознан — автозакрытие запрещено"
        if event_class not in CLOSEABLE_CLASSES:
            return f"класс «{event_class}» несовместим с закрытием"
        return ""
    if decision == "escalate":
        return ""
    return f"неизвестное решение «{decision}»"
