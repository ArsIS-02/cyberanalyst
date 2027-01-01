# Справочник хостов лаборатории monitoring.test

Актуально на 24–25.12.2026. Подтверждено владельцем и замерами Graylog (gl2_remote_ip).

## Linux-инфраструктура (LAN 192.168.1.0/24)

| Хост | IP | Роль | Питание |
|---|---|---|---|
| redos-server | 192.168.1.137 | Сервер мониторинга: Graylog+OpenSearch, ticketbridge, HostDeck (podman), Caddy (*.apps.monitoring.test), beats/RAW :5046/:9095 | постоянно |
| redosrp16 | 192.168.1.55 | Wazuh 5.0 стек (podman, /mnt/wazuh-ssd), HomeRepo (:443 через Caddy), Fluent Bit | постоянно |
| redos-raspi | 192.168.1.149 | Raspberry Pi, лёгкие агенты | постоянно |
| homeserver | 192.168.1.56 | SMB-сервер | постоянно |
| homelab | 192.168.1.210 | РЕД ОС, сервисы | постоянно |
| server | 192.168.1.50 | РЕД ОС, сервисы | постоянно |
| wazuh | 192.168.1.117 | Wazuh-площадка | почти постоянно |
| wazuh-homelab | 192.168.1.37 | Wazuh-площадка | включён |
| RedOS-Workstation | 192.168.1.145 | Рабочая станция владельца (РЕД ОС 8.0.3). **DUAL-BOOT: один физический ПК с W11-Desktop** (MSI MS-7850, i7-4790K) — одновременно активна только одна ОС | ВЫКЛЮЧАЕТСЯ владельцем (expected_offline) |
| Keenetic-7625 | 192.168.1.1 | Роутер, DNS *.monitoring.test, syslog → Graylog; WAN 92.248.253.97 (PPPoE) | постоянно |

## Windows / домен

| Хост | IP | Примечание |
|---|---|---|
| DC (dc.arsentyev.local) | 192.168.1.254 | AD DS, домен arsentyev.local, Sysmon+winlogbeat, Zabbix, Wazuh |
| W11-Desktop | 192.168.1.147 | Windows 11, ВЫКЛЮЧАЕТСЯ владельцем (~20:00); SSH igor@w11-desktop (ATT&CK-smoke), Zabbix. **DUAL-BOOT: тот же физический ПК, что RedOS-Workstation** (MSI MS-7850, i7-4790K) — одновременно активна только одна ОС |

## Apple — ТРИ РАЗНЫХ устройства (не путать!)

| Устройство | IP / VPN | Источники в Graylog | Примечание |
|---|---|---|---|
| MacMiniM2 — консоль владельца (здесь работает Kimi desktop и этот агент) | 192.168.1.3 | MacMiniM2, macminim2 | osquery (hostIdentifier MacMiniM2), filebeat→:5046, bzt-stream, wazuh-agent, zabbix, hostdeck, beszel, velociraptor. Имя устройства ТОЛЬКО MacMiniM2 |
| MacBookPro — офисная машина, ПОСТОЯННО в VPN | 172.16.6.2 (VPN) | MacBook-Pro (osquery), macbook-pro (bzt) | Реальное имя — MacBookPro. 23.12 установлен пакет «Мультитул» (JXA osascript Metal/GPU-детект — его компонент) |
| MacBookPro-M4Pro — ноутбук, кочует дом↔офис | дома 192.168.1.5; VPN периодически | MacBookPro-M4Pro, macbookpro-m4pro | DNS: macbookpro-m4pro |

ВАЖНО: `MacBook-Pro` ≠ `MacBookPro-M4Pro` — разные машины (офисная vs кочующая).

## Связи физических и логических устройств (26.12.2026)

**W11-Desktop (192.168.1.147) и RedOS-Workstation (192.168.1.145) — ОДИН физический компьютер** (MSI MS-7850, Intel Core i7-4790K) в режиме dual-boot:
- одновременно работает только одна ОС (Windows 11 Pro ИЛИ РЕД ОС 8.0.3);
- события/алерты с обоих hostname — это ОДНО устройство владельца, а не два хоста;
- НЕ трактовать поочерёдную активность .145 и .147 как перемещение между хостами и НЕ строить между ними цепочки латерального движения;
- типичный режим: днём — РЕД ОС (работа владельца), для ATT&CK-smoke загружается Windows 11; ~20:00 выключается;
- GLPI: карточки id 3 (RedOS-Workstation) и id 6 (W11-Desktop), в комментариях взаимные ссылки;
- HomeWiki: статья «База активов лаборатории» (art-assets-inventory), раздел «Физические ↔ логические устройства».

## Сервисы → хосты

- Graylog/OpenSearch: redos-server; UI graylog.apps.monitoring.test
- IRIS (DFIR): iris.apps.monitoring.test (за Caddy на redos-server)
- Wazuh 5.0: redosrp16; UI wazuh.apps.monitoring.test
- HomeRepo: redosrp16 (homerepo.apps.monitoring.test)
- HostDeck: redos-server; UI hostdeck.apps.monitoring.test
- Jenkins: джобы deploy-homewiki, log-freshness-watch, attck-smoke-weekly, canary-nightly, graylog-config-snapshot, index-failures-watch
- TrafficLens: trafficlens.apps.monitoring.test
- homewiki: homewiki.apps.monitoring.test
- Open Notebook (локальный LLM/RAG): myopennotebook.macminim2.local, Ollama на MacMiniM2 (qwen2.5:7b-instruct)
