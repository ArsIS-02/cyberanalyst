# Примеры системного автозапуска

Это обезличенные шаблоны проверенной конфигурации LaunchDaemon для macOS.
Перед установкой замените:

- пользователя `admin` и домашние пути;
- `/Volumes/Data` и `CHANGE_ME_VOLUME_UUID`;
- `opennotebook.example.local` и `192.0.2.10`;
- при необходимости имена контейнеров и путь к Podman sparsebundle.

Модели Ollama должны находиться на внутреннем диске. Полное руководство,
условия FileVault и порядок проверки: [`docs/autostart-macos.md`](../../docs/autostart-macos.md).
