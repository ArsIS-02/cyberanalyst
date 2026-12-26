---
name: building-detection-rules-with-sigma
description: Написание и конвертация детектов в формате Sigma (pySigma, бэкенды SIEM). Use when создание/тюнинг правил Graylog, sigma2graylog. Keywords: sigma, pysigma, detection-as-code, logsource.
domain: cybersecurity
tags: [sigma, detection-engineering, graylog]
source: mukul975/anthropic-cybersecurity-skills (Apache-2.0), сжато для RAG 27.12.2026
mitre_attack: []
---

# Sigma Detection Rules — паттерн лаборатории

## Когда применять
- Новый детект для Graylog: писать в Sigma → конвертировать sigma2graylog
- Тюнинг существующих правил: исключения оформлять в Sigma-логике (not filter), затем переносить
- Импорт правил SigmaHQ под наши источники логов (osquery macOS, auditd, Windows events, Zabbix)

## Структура правила
- logsource: product (windows/linux/macos) + category/service — должно совпадать с нашими полями (name: sudo_commands, audit EXECVE и т.п.)
- detection: selection + condition; исключения — через `filter` + `condition: selection and not filter`
- falsepositives: обязательно заполнять — это база будущих исключений

## Порядок
1. Сначала охота: ad-hoc запрос в Graylog подтверждает, что паттерн ловит нужное.
2. Промоут в Sigma: selection = запрос, filter = подтверждённые легитимные паттерны.
3. Конвертация sigma2graylog → проверка на тестовом событии.
4. Версионирование: правило в git (Graylog_streams-alerts), история изменений.

## Качество правила
- Маппинг на ATT&CK (technique id) обязателен — используется в вердиктах
- Порог/окно: storm-правила тестировать на исторических данных, чтобы не ловить плановые пики
- Detection-as-Code: каждое изменение через коммит с причиной
