#!/bin/sh
# Модели на внутреннем диске: macOS запрещает фоновый доступ к внешним томам до входа.
export HOME=/Users/admin
export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
MODELS_DIR=/Users/admin/.ollama/models

ready=0
i=0
while [ "$i" -lt 150 ]; do
  if [ -d "$MODELS_DIR" ]; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 2
done

if [ "$ready" -ne 1 ]; then
  echo "$(date '+%Y-%m-%d %H:%M:%S') ОШИБКА: каталог моделей недоступен: $MODELS_DIR"
  exit 1
fi

exec /opt/homebrew/opt/ollama/bin/ollama serve
