#!/bin/bash
# Ночной конвейер пополнения знаний Кибераналитика (02:12 ЕКБ ежедневно):
#   1. вики → knowledge (sync_wiki.py)
#   2. ретроспектива закрытых за сутки алертов (dry-run, вердикты в history)
#   3. knowledge → Open Notebook (learn.py sync)
set -u
cd "$(dirname "$0")"
PY=/usr/bin/python3
LOG=logs/nightly.log
mkdir -p logs
{
  echo "=== $(date '+%Y-%m-%d %H:%M:%S') ночной конвейер: старт ==="
  echo "--- шаг 1/3: sync_wiki ---"
  $PY sync_wiki.py 2>&1 | tail -5
  echo "--- шаг 2/3: ретроспектива --recent-closed ---"
  $PY triage.py --recent-closed 2>&1 | tail -30
  echo "--- шаг 3/3: learn.py sync (Open Notebook) ---"
  $PY -u learn.py sync 2>&1 | tail -10
  echo "=== $(date '+%Y-%m-%d %H:%M:%S') ночной конвейер: финиш ==="
} >> "$LOG" 2>&1
