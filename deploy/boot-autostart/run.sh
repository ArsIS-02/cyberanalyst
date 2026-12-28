#!/bin/sh
# Запуск триаж-агента: обработка новых открытых алертов IRIS.
export HOME=/Users/admin
export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
cd /Users/admin/triage-agent || exit 1

# При загрузке системы ждём готовности Ollama до пяти минут.
ready=0
i=0
while [ "$i" -lt 150 ]; do
  if /usr/bin/curl -sS --connect-timeout 2 --max-time 3 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 2
done
[ "$ready" -eq 1 ] || exit 1

/usr/bin/python3 triage.py >> logs/run.log 2>&1

# Ежесуточное обновление: статьи HomeWiki + выгрузка базы в Open Notebook.
MARK=knowledge/wiki/_index.md
if [ ! -f "$MARK" ] || find "$MARK" -mtime +1 | grep -q .; then
  /usr/bin/python3 sync_wiki.py >> logs/wiki.log 2>&1
  /usr/bin/python3 learn.py sync >> logs/notebook.log 2>&1
fi
