#!/bin/bash
# Ночной конвейер пополнения знаний Кибераналитика (02:12 ЕКБ ежедневно):
#   1. вики → knowledge (sync_wiki.py)
#   2. ретроспектива закрытых за сутки алертов (dry-run, вердикты в history)
#   3. локальная модель → предложения паттернов в карантин pending
#   4. knowledge → Open Notebook (learn.py sync)
#   5. псевдонимизация и дистилляция для LoRA
#   6. протокол сессии обучения у Учителя (teacher_journal.py)
set -u
cd "$(dirname "$0")"
PY=/usr/bin/python3
LOG=logs/nightly.log
mkdir -p logs
{
  echo "=== $(date '+%Y-%m-%d %H:%M:%S') ночной конвейер: старт ==="
  echo "--- шаг 1/5: sync_wiki ---"
  $PY sync_wiki.py 2>&1 | tail -5
  echo "--- шаг 2/5: ретроспектива --recent-closed ---"
  $PY triage.py --recent-closed 2>&1 | tail -30
  echo "--- шаг 3/5: learn.py suggest (карантин pending) ---"
  $PY learn.py suggest 2>&1 | tail -10
  echo "--- шаг 4/5: learn.py sync (Open Notebook) ---"
  $PY -u learn.py sync 2>&1 | tail -10
  echo "--- шаг 5/5: distill.py (псевдонимизация + датасет для LoRA) ---"
  set -a; [ -f config.env ] && . ./config.env; set +a
  $PY distill.py 2>&1 | tail -15
  echo "--- шаг 6/6: teacher_journal.py (протокол сессии у Учителя) ---"
  $PY teacher_journal.py write 2>&1 | tail -3
  echo "=== $(date '+%Y-%m-%d %H:%M:%S') ночной конвейер: финиш ==="
} >> "$LOG" 2>&1
