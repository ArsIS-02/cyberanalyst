# Типовые легитимные паттерны лаборатории (whitelist для триажа)

Подтверждено владельцем по состоянию на 25.12.2026. Использовать для оценки алертов;
при несовпадении с паттерном — помечать «ТРЕБУЕТСЯ ПРОВЕРКА АНАЛИТИКОМ».

## Учебные/плановые активности

- ATT&CK-smoke: Jenkins-джоба attck-smoke-weekly; маркеры вида `smk-t<техника>-<timestamp>-<n>`;
  запуск на W11-Desktop по SSH igor@w11-desktop, Encoded PowerShell (T1059) и T1105 —
  чередование по ISO-неделе. Ручные прогоны владельца аналогичны.
- canary-nightly, log-freshness-watch, index-failures-watch, graylog-config-snapshot —
  служебные джобы Jenkins, сами не атаки, но могут порождать availability-алерты.

## Активность владельца (подтверждена)

- Обновления ПО на хостах: macOS update, пакеты через установщики — подтверждено, закрывать без уточнения.
- Снятие карантина xattr с браузеров владельца (`xattr -d com.apple.quarantine` для
  /Applications/Yandex.app, /Applications/Google Chrome.app) на Mac-хостах владельца —
  штатный способ обновления браузеров в этой лаборатории. Подтверждено владельцем
  как постоянный паттерн: закрывать без дополнительного уточнения, в вердикте писать
  «подтверждённая активность владельца (постоянный паттерн обновления браузера)».
- Плановые выключения: W11-Desktop (~20:00 ежедневно), RedOS-Workstation — availability-алерты
  по ним НЕ эскалировать без уточнения (expected_offline в HomeRepo).
- Подключение личного смартфона (не Apple) по USB к MacBookPro-M4Pro — легитимно.
- AirDrop между устройствами владельца (sharingd) — легитимно.
- Пакет «Мультитул» на MacBookPro (офис): JXA osascript, Metal/GPU-детект — его компоненты.
- Подтверждено владельцем 26.12.2026 (разово): всплеск sudo ×16, остановка агентов
  launchctl, отключение фаервола socketfilterfw/pfctl, plist-изменения и «обратная
  оболочка» /dev/tcp + pty.spawn на MacBook-Pro — всё компоненты и тесты установки
  «Мультитула». При ПОВТОРЕНИИ таких событий вне контекста установки — эскалировать.
- TRAFFICLENS-алерты 3089–3098 (26.12.2026) — совпадения с IOC из тестовых дампов
  трафика владельца. Это РАЗОВОЕ подтверждение: реальные IOC-хиты в будущем —
  ВСЕГДА эскалировать (внешний IOC-адрес = жёсткий предохранитель).
- RustDesk на DC (dc.arsentyev.local) — установлен владельцем.
- VMware IDHelper на Mac-хостах — легитимный компонент VMware Fusion.
- gunicorn на homeserver, sudo nano /etc/hosts — ручная настройка владельца.

## Активность AI-агента Kimi (легитимная, помечать в вердикте)

- Рабочий каталог агента: /Users/igor/Documents/kimi/tasks/ на MacMiniM2.
- Характерные процессы: grep/ripgrep по конфигам и секретам (поиск переменных окружения),
  ssh/sshpass к хостам лаборатории, osquery-запросы, curl к API лаборатории.
- SSH-подключения к Keenetic-7625 и хостам с redos-server — административные работы
  по поручению владельца (например, hardening роутера 25.12: ip http security-level private).

## Внешние угрозы (НЕ легитимны)

- Брутфорс веб-интерфейса Keenetic с внешних IOC-адресов — lockout-policy блокирует;
  25.12.2026 веб-морда и WebDAV переведены в security-level private (WAN закрыт).
- IOC-адреса из blacklist-таблицы Graylog — всегда эскалировать.

## Шумовые паттерны (операционный фон)

- Штормы macOS: kernel Wi-Fi/UWB periodic measurement, sharingd BLE — фильтруются в шиппере.
- Прогресс-записи PowerShell CLIXML в кодировке CP866 — артефакт remoting, не угроза.

## SELinux на РЕД ОС (операционные сбои, НЕ атаки)

- **203/EXEC + «Permission denied» при исполняемом файле и пустом ausearch** — скрытый
  dontaudit-отказ SELinux, а не битые права. Диагностика: `setenforce 0` → restart сервиса
  (запустился = SELinux), отказы ловить после `semodule -DB` (потом вернуть `semodule -B`).
- **Регрессия после обновления selinux-policy + fixfiles restore (relabeling)**: контексты
  сбрасываются в `user_home_t`, и политика запрещает `init_t` исполнять файлы из /home.
  Постоянное решение: `semanage fcontext -a -t bin_t '<путь>(/.*)?'` + `restorecon -Rv`
  (НЕ chcon — сотрётся следующим relabeling). Прецедент 26.12.2026: webfilemanager
  на homeserver, вики-статья art-selinux-systemd-home-service.
- **Долгий `fixfiles restore` в конце dnf upgrade на RPi** (SD-карта, до 15+ мин) — норма,
  прерывать опасно (файлы останутся с битыми метками).
- Конфликт пакетов `brcmfmac-firmware` ↔ `linux-firmware-raspberrypi-20240528` на всех
  RPi-хостах (26.12.2026) — ошибка упаковки репозитория РЕД ОС, решается
  `rpm -Uvh --replacefiles`; «перемещен» в `rpm -V` после этого — ожидаемая косметика.
- AVC-шум zabbix_t → zabbix_script_t (noatsecure) — известный фон, не инцидент.
- AVC-шум comm=beszel (агент мониторинга Beszel на homeserver): ausearch пуст (скрытый
  dontaudit-отказ), сервис работает — фон без функционального влияния. 26.12.2026
  исключён из правила Graylog «LNX - Отказ SELinux (AVC)» (NOT comm:beszel, бэкап
  /tmp/gl-rule-6ad30abacc18050c4f1d7ddf-backup.json на redos-server).
