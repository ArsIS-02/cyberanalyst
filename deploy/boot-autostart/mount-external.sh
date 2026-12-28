#!/bin/zsh
# Монтирование обязательного внешнего хранилища до входа пользователя.
set -u
export PATH=/usr/sbin:/usr/bin:/bin:/sbin

VOLUME_UUID='CHANGE_ME_VOLUME_UUID'
REQUIRED_PATH='/Volumes/Data/podman-data.sparsebundle'

log() {
  print -r -- "$(date '+%Y-%m-%d %H:%M:%S') $*"
}

# diskN меняется между загрузками, поэтому используем только Volume UUID.
for attempt in {1..150}; do
  if [[ -d "$REQUIRED_PATH" ]]; then
    log "Data смонтирован, обязательное хранилище доступно"
    exit 0
  fi

  /usr/sbin/diskutil mount "$VOLUME_UUID" >/dev/null 2>&1 || true
  sleep 2
done

log "ОШИБКА: Data не смонтирован за 5 минут"
exit 1
