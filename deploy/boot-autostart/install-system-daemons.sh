#!/bin/zsh
# Установка системных LaunchDaemon для работы без входа пользователя.
set -e
if [[ $(id -u) -ne 0 ]]; then
  echo "Запустите с правами администратора" >&2
  exit 1
fi

SOURCE=${0:A:h}
LABELS=(sh.cyberanalyst.mount-external sh.brew.ollama sh.triage-agent.triage sh.triage-agent.nightly sh.opennotebook.stack-autostart sh.opennotebook.mdns-alias)
USER_LABELS=(sh.brew.ollama sh.triage-agent.triage sh.triage-agent.nightly sh.opennotebook.stack-autostart sh.opennotebook.mdns-alias)
BACKUP="/Users/admin/triage-agent/backups/boot-autostart/$(date '+%Y%m%d-%H%M%S')"
MODELS_DIR=/Users/admin/.ollama/models

# Не переключаем службу, пока локальная копия моделей не готова.
if [[ ! -d "$MODELS_DIR/blobs" || ! -d "$MODELS_DIR/manifests" ]]; then
  echo "ОШИБКА: модели Ollama не скопированы в $MODELS_DIR" >&2
  exit 3
fi

# Не прерываем активный разбор алерта: ждём безопасного окна между проходами.
attempt=0
while /usr/bin/pgrep -f 'Python triage.py' >/dev/null 2>&1; do
  if [[ $attempt -ge 300 ]]; then
    echo "Разбор не завершился за 10 минут. Повторите установку позже." >&2
    exit 2
  fi
  echo "Ожидание завершения текущего разбора алерта..."
  sleep 2
  attempt=$((attempt + 1))
done

/bin/mkdir -p "$BACKUP"
for label in "${LABELS[@]}"; do
  [[ ! -f "/Library/LaunchDaemons/$label.plist" ]] || /bin/cp -p "/Library/LaunchDaemons/$label.plist" "$BACKUP/$label.plist"
done
for file in /Users/admin/start-stack.sh /Users/admin/triage-agent/run.sh /Users/admin/triage-agent/run-ollama.sh; do
  [[ ! -f "$file" ]] || /bin/cp -p "$file" "$BACKUP/"
done
echo "Резервная копия: $BACKUP"

# Отключаем пользовательские копии, чтобы после следующего входа не было дублей.
for label in "${USER_LABELS[@]}"; do
  /bin/launchctl disable gui/501/$label 2>/dev/null || true
  /bin/launchctl bootout gui/501/$label 2>/dev/null || true
done

/usr/bin/install -m 755 -o admin -g staff "$SOURCE/run.sh" /Users/admin/triage-agent/run.sh
/usr/bin/install -m 755 -o admin -g staff "$SOURCE/run-ollama.sh" /Users/admin/triage-agent/run-ollama.sh
/usr/bin/install -m 755 -o admin -g staff "$SOURCE/start-stack.sh" /Users/admin/start-stack.sh
/bin/mkdir -p /Users/admin/triage-agent/logs /usr/local/libexec
/usr/sbin/chown -R admin:staff /Users/admin/triage-agent/logs
/usr/bin/install -m 755 -o root -g wheel "$SOURCE/mount-external.sh" /usr/local/libexec/cyberanalyst-mount-external

for label in "${LABELS[@]}"; do
  /usr/bin/install -m 644 -o root -g wheel "$SOURCE/plists/$label.plist" "/Library/LaunchDaemons/$label.plist"
done

# Системный домен запускается при загрузке хоста, а не при входе в графическую сессию.
# bootout выполняется асинхронно: повторяем bootstrap, пока launchd удалит старую запись.
for label in "${LABELS[@]}"; do
  /bin/launchctl bootout system/$label 2>/dev/null || true
  registered=0
  for attempt in {1..15}; do
    if /bin/launchctl bootstrap system "/Library/LaunchDaemons/$label.plist" 2>/dev/null; then
      registered=1
      echo "installed system/$label"
      break
    fi
    sleep 2
  done
  if [[ $registered -ne 1 ]]; then
    echo "ОШИБКА: не удалось зарегистрировать system/$label" >&2
    /bin/launchctl bootstrap system "/Library/LaunchDaemons/$label.plist"
    exit 1
  fi
done

for label in "${LABELS[@]}"; do
  /bin/launchctl print system/$label >/dev/null
  echo "verified system/$label"
done
