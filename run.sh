#!/bin/sh
# Запуск триаж-агента: обработка новых открытых алертов IRIS.
cd /Users/admin/triage-agent || exit 1
/usr/bin/python3 triage.py >> logs/run.log 2>&1

# Ежесуточное обновление: статьи HomeWiki + выгрузка базы в Open Notebook.
MARK=knowledge/wiki/_index.md
if [ ! -f "$MARK" ] || find "$MARK" -mtime +1 | grep -q .; then
  /usr/bin/python3 sync_wiki.py >> logs/wiki.log 2>&1
  /usr/bin/python3 learn.py sync >> logs/notebook.log 2>&1
fi
