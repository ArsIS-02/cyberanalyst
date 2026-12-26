# Справочник хостов лаборатории example.com

Актуально на 24–25.12.2026. Подтверждено владельцем и замерами Graylog (gl2_remote_ip).

## Linux-инфраструктура (LAN 192.0.2.0/24)

| Хост | IP | Роль | Питание |
|---|---|---|---|
| host-monitor | 192.0.2.137 | Сервер мониторинга: Graylog+OpenSearch, ticketbridge, HostDeck (podman), Caddy (*.apps.example.com), beats/RAW :5046/:9095 | постоянно |
| host-edr | 192.0.2.55 | Wazuh 5.0 стек (podman, /mnt/wazuh-ssd), HomeRepo (:443 через Caddy), Fluent Bit | постоянно |
| host-rpi | 192.0.2.149 | Raspberry Pi, лёгкие агенты | постоянно |
| host-smb | 192.0.2.56 | SMB-сервер | постоянно |
| host-services | 192.0.2.210 | РЕД ОС, сервисы | постоянно |
| server | 192.0.2.50 | РЕД ОС, сервисы | постоянно |
| wazuh | 192.0.2.117 | Wazuh-площадка | почти постоянно |
| host-edr2 | 192.0.2.37 | Wazuh-площадка | включён |
| host-linux-pc | 192.0.2.145 | Рабочая станция владельца (РЕД ОС 8.0.3). **DUAL-BOOT: один физический ПК с host-win11-pc** (MSI MS-7850, i7-4790K) — одновременно активна только одна ОС | ВЫКЛЮЧАЕТСЯ владельцем (expected_offline) |
| edge-router | 192.0.2.1 | Роутер, DNS *.example.com, syslog → Graylog; WAN 203.0.113.10 (PPPoE) | постоянно |

## Windows / домен

| Хост | IP | Примечание |
|---|---|---|
| DC (dc.example.local) | 192.0.2.254 | AD DS, домен example.local, Sysmon+winlogbeat, Zabbix, Wazuh |
| host-win11-pc | 192.0.2.147 | Windows 11, ВЫКЛЮЧАЕТСЯ владельцем (~20:00); SSH owner@host-win11-pc (ATT&CK-smoke), Zabbix. **DUAL-BOOT: тот же физический ПК, что host-linux-pc** (MSI MS-7850, i7-4790K) — одновременно активна только одна ОС |

## Apple — ТРИ РАЗНЫХ устройства (не путать!)

| Устройство | IP / VPN | Источники в Graylog | Примечание |
|---|---|---|---|
| host-console — консоль владельца (здесь работает Kimi desktop и этот агент) | 192.0.2.3 | host-console, host-console | osquery (hostIdentifier host-console), filebeat→:5046, bzt-stream, wazuh-agent, zabbix, hostdeck, beszel, velociraptor. Имя устройства ТОЛЬКО host-console |
| host-office — офисная машина, ПОСТОЯННО в VPN | 198.51.100.6 (VPN) | host-office (osquery), host-office (bzt) | Реальное имя — host-office. 23.12 установлен пакет «Мультитул» (JXA osascript Metal/GPU-детект — его компонент) |
| host-laptop — ноутбук, кочует дом↔офис | дома 192.0.2.5; VPN периодически | host-laptop, host-laptop | DNS: host-laptop |

ВАЖНО: `host-office` ≠ `host-laptop` — разные машины (офисная vs кочующая).

## Связи физических и логических устройств (26.12.2026)

**host-win11-pc (192.0.2.147) и host-linux-pc (192.0.2.145) — ОДИН физический компьютер** (MSI MS-7850, Intel Core i7-4790K) в режиме dual-boot:
- одновременно работает только одна ОС (Windows 11 Pro ИЛИ РЕД ОС 8.0.3);
- события/алерты с обоих hostname — это ОДНО устройство владельца, а не два хоста;
- НЕ трактовать поочерёдную активность .145 и .147 как перемещение между хостами и НЕ строить между ними цепочки латерального движения;
- типичный режим: днём — РЕД ОС (работа владельца), для ATT&CK-smoke загружается Windows 11; ~20:00 выключается;
- GLPI: карточки id 3 (host-linux-pc) и id 6 (host-win11-pc), в комментариях взаимные ссылки;
- HomeWiki: статья «База активов лаборатории» (art-assets-inventory), раздел «Физические ↔ логические устройства».

## Сервисы → хосты

- Graylog/OpenSearch: host-monitor; UI graylog.apps.example.com
- IRIS (DFIR): iris.apps.example.com (за Caddy на host-monitor)
- Wazuh 5.0: host-edr; UI wazuh.apps.example.com
- HomeRepo: host-edr (homerepo.apps.example.com)
- HostDeck: host-monitor; UI hostdeck.apps.example.com
- Jenkins: джобы deploy-homewiki, log-freshness-watch, attck-smoke-weekly, canary-nightly, graylog-config-snapshot, index-failures-watch
- TrafficLens: trafficlens.apps.example.com
- homewiki: homewiki.apps.example.com
- Open Notebook (локальный LLM/RAG): myopennotebook.host-console.local, Ollama на host-console (qwen2.5:14b-instruct)
