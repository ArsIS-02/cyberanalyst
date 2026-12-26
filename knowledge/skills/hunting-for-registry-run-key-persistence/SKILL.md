---
name: hunting-for-registry-run-key-persistence
description: Охота на закрепление через ключи Run в реестре Windows (T1547.001) — аналог правила macOS «новый plist в автозагрузке». Use when разбор алертов автозагрузки на хостах лаборатории. Keywords: registry, run key, autorun, T1547.001, sysmon 12/13.
domain: cybersecurity
tags: [persistence, windows, registry, autoruns, macos-plist]
source: mukul975/anthropic-cybersecurity-skills (Apache-2.0), сжато для RAG 27.12.2026
mitre_attack: [T1547.001, T1543.001, T1543.004]
---

# Registry Run Key / Autoload Persistence — паттерн лаборатории

## Когда применять (наши правила Graylog)
- «macOS — Новый/изменённый plist в автозагрузке» (LaunchAgents/LaunchDaemons)
- Windows: Sysmon 12/13 (создание/изменение значения реестра) в Run/RunOnce

## Ключевые локации
- Windows: HKLM/HKCU\...\CurrentVersion\Run, RunOnce, Winlogon\Shell, Image File Execution Options
- macOS: ~/Library/LaunchAgents, /Library/LaunchAgents, /Library/LaunchDaemons

## Индикаторы подозрительного
- Значение указывает на временный каталог, Downloads, скрытый путь
- Без подписи / без очевидного производителя
- Имя, имитирующее системное (с одной изменённой буквой)
- Создано сразу после установки неизвестного ПО

## Порядок разбора
1. Что добавлено: полный путь, аргументы, УЗ-владелец.
2. Кто создал: процесс-родитель (Sysmon 12/13 на Windows; FSEvents/osquery на macOS).
3. Совпадает ли с установкой ПО владельцем (обновления, новые приложения).
4. Репутация файла: хэш, подпись, известность.

## Критерии вердикта
- Установка/обновление ПО владельцем (антивирус, мультитул, Яндекс) — легитимно при подтверждении.
- Неизвестный файл из временного каталога — угроза, эскалация, инцидент.
