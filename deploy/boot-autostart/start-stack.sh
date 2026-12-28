#!/bin/zsh
# Восстановление Open Notebook после перезагрузки и при сбое стека.
# Системный LaunchDaemon запускает сценарий до входа пользователя и раз в 60 секунд.
export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
LOG=/Users/admin/open-notebook-stack.log
SPARSEBUNDLE=/Volumes/Data/podman-data.sparsebundle
COMPOSE_FILE=/Volumes/PodmanData/open-notebook/docker-compose.yml
URL=https://opennotebook.example.local/
CONTAINERS=(open-notebook_surrealdb_1 open-notebook_open_notebook_1 open-notebook_caddy_1)

log() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"
}

# Штатное состояние: не трогаем Podman и не заполняем журнал лишними записями.
if curl -k -sS --connect-timeout 2 --max-time 4 "$URL" >/dev/null 2>&1; then
  exit 0
fi

log "восстановление: старт"

# До входа пользователя внешний диск монтирует sh.cyberanalyst.mount-external.
storage_ready=0
for attempt in {1..150}; do
  if [[ -d "$SPARSEBUNDLE" ]]; then
    storage_ready=1
    break
  fi
  sleep 2
done
if [[ $storage_ready -ne 1 ]]; then
  log "ОШИБКА: внешний диск Data недоступен"
  exit 1
fi

# Дождаться монтирования данных; при необходимости подключить sparsebundle.
for attempt in {1..30}; do
  [[ -f "$COMPOSE_FILE" ]] && break
  if [[ ! -d /Volumes/PodmanData ]]; then
    hdiutil attach "$SPARSEBUNDLE" >> "$LOG" 2>&1
  fi
  sleep 2
done
if [[ ! -f "$COMPOSE_FILE" ]]; then
  log "ОШИБКА: данные Open Notebook недоступны"
  exit 1
fi

# Запускать виртуальную машину только если она действительно остановлена.
machine_state=$(podman machine inspect --format '{{.State}}' 2>>"$LOG" || echo unknown)
if [[ "$machine_state" != running ]]; then
  podman machine start >> "$LOG" 2>&1
fi

# Дождаться готовности Podman API.
ready=0
for attempt in {1..30}; do
  if podman info >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [[ $ready -ne 1 ]]; then
  log "ОШИБКА: Podman API не готов"
  exit 1
fi

# Запускаем только контейнеры Open Notebook, никакие посторонние.
for name in "${CONTAINERS[@]}"; do
  state=$(podman container inspect --format '{{.State.Status}}' "$name" 2>>"$LOG" || echo missing)
  if [[ "$state" != running ]]; then
    log "запуск контейнера: $name"
    podman start "$name" >> "$LOG" 2>&1
  fi
done

# Проверяем реальную готовность веб-панели, а не только процессы.
for attempt in {1..45}; do
  if curl -k -sS --connect-timeout 2 --max-time 4 "$URL" >/dev/null 2>&1; then
    log "восстановление: веб-панель доступна"
    exit 0
  fi
  sleep 2
done

log "ОШИБКА: контейнеры запущены, но веб-панель не отвечает"
exit 1
