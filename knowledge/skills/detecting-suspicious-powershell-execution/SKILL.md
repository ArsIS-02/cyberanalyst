---
name: detecting-suspicious-powershell-execution
description: Охота на подозрительный запуск PowerShell по событиям Windows (4104 script block, 4688, Sysmon). Use when разбор алертов PowerShell на Windows-хостах лаборатории. Keywords: powershell, 4104, scriptblock, sysmon, T1059.001.
domain: cybersecurity
tags: [powershell, windows, threat-hunting, script-block-logging]
source: mukul975/anthropic-cybersecurity-skills (Apache-2.0), сжато для RAG 27.12.2026
mitre_attack: [T1059.001, T1059.003, T1562.001]
---

# Suspicious PowerShell Execution — паттерн лаборатории

## Когда применять (наши правила Graylog)
- Алерты по PowerShell на W11-Desktop / Windows Server
- Связанные: «Encoded PowerShell», «Изменение группы Администраторы»

## Ключевые источники
- Event 4104 (Script Block Logging) — полный текст скрипта
- Event 4688 (Process Creation) с cmdline powershell.exe/pwsh.exe
- Sysmon 1 (process), 3 (network), 7 (image load)

## Индикаторы подозрительного
- `-enc`, `-nop`, `-w hidden`, `-ep bypass`, `IEX`, `IWR`/`curl http` в одной строке
- Запуск из Office-процесса (WINWORD → powershell)
- Запуск от непривилегированной УЗ в неурочное время
- `Add-MpPreference -ExclusionPath`, `Set-MpPreference -DisableRealtimeMonitoring`
- Загрузка AMSI-bypass паттернов (`amsi.dll` patching, `[Ref].Assembly.GetType`)

## Порядок разбора
1. Родительский процесс (4688 ParentProcessName) — Office/браузер = красный флаг.
2. Содержимое 4104 — что реально исполнялось.
3. Сетевая активность процесса (Sysmon 3) — куда ходил.
4. Сеанс УЗ и совпадение с активностью владельца.

## Критерии вердикта
- Office→PowerShell, download cradle, AMSI bypass — угроза, эскалация, инцидент регистрируется.
- Плановые скрипты администрирования от известной УЗ — легитимно при подтверждении владельца.
