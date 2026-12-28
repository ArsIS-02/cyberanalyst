# Автономный запуск на macOS без входа пользователя

Проверенная 28.12.2026 конфигурация: после **обычной перезагрузки** Ollama,
Open Notebook и системный планировщик Кибераналитика восстанавливаются без
входа в графическую сессию macOS. Доступность веб-панели подтверждена с другого
устройства; Ollama отвечает через `/api/tags`, повторных запретов TCC в журнале нет.

![Схема автономного запуска](diagram/boot-autostart.png)

Для ежедневной проверки очереди, кодовых фраз и типовых сбоев используйте
[шпаргалку администратора](admin-cheatsheet.md).

## 1. Почему LaunchAgent было недостаточно

LaunchAgent в `~/Library/LaunchAgents` принадлежит пользовательской сессии и
запускается после входа пользователя. Для автономного хоста нужны системные
LaunchDaemon в `/Library/LaunchDaemons`: их регистрирует основной `launchd`
после загрузки macOS, до создания графической сессии.

Пользовательские копии служб отключаются, чтобы не было двух экземпляров Ollama
или конкурирующих запусков триажа.

## 2. Компоненты

| Служба | Назначение |
|---|---|
| `sh.cyberanalyst.mount-external` | Монтирует внешний том по Volume UUID; не зависит от меняющегося имени `diskN` |
| `sh.brew.ollama` | Запускает Ollama с моделями на внутреннем диске |
| `sh.triage-agent.triage` | Выполняет проход очереди IRIS при загрузке и затем каждые 300 секунд |
| `sh.triage-agent.nightly` | Запускает ночной конвейер знаний в 02:12 |
| `sh.opennotebook.stack-autostart` | Поднимает rootless Podman и контейнеры Open Notebook, проверяет панель каждые 60 секунд |
| `sh.opennotebook.mdns-alias` | Публикует локальный DNS-алиас панели; параметры примера нужно заменить |

Системные plist-файлы находятся в `deploy/boot-autostart/plists/`, сценарии —
рядом в `deploy/boot-autostart/`.

## 3. Ключевая проблема: TCC и внешний диск

До входа пользователя macOS отклоняла чтение моделей Ollama с внешнего тома:

```text
System Policy: ollama(...) deny(1) file-read-data /Volumes/Data/ollama/models/blobs
Refusing TCCAccessRequest for service kTCCServiceSystemPolicyRemovableVolumes
... in background session
```

Сообщение `listen tcp 0.0.0.0:11434: bind: address already in use` было
вторичным симптомом повторных попыток запуска, а не доказательством дубля
LaunchAgent. В журнале одновременно присутствовали отказы доступа к моделям.

**Решение:** модели перенесены на внутренний диск. Внешний том остался только
для данных Podman/Open Notebook, которые в этой конфигурации успешно запускаются
до графического входа.

| Данные | Расположение в примере |
|---|---|
| Модели Ollama | `/Users/admin/.ollama/models` |
| Sparsebundle Podman | `/Volumes/Data/podman-data.sparsebundle` |
| Compose-файл Open Notebook | `/Volumes/PodmanData/open-notebook/docker-compose.yml` |
| Конфигурация и секреты агента | `/Users/admin/triage-agent/config.env`, права `600` |

В проверенном случае три модели занимали 13 ГиБ. Перед копированием проверьте
свободное место командой `df -h /`.

## 4. FileVault: условие полностью автономной загрузки

При включённом FileVault обычная перезагрузка останавливается на
предзагрузочном экране. Пока диск не разблокирован паролем, macOS и её службы
не запускаются.

`sudo fdesetup authrestart` разблокирует диск **только для одной запланированной
перезагрузки**. Это полезно для контрольной проверки, но не является постоянным
решением и не помогает после внезапной потери питания.

Для выделенного стационарного хоста лаборатории владелец явно принял решение
отключить FileVault:

```sh
sudo fdesetup disable
fdesetup status
# FileVault is Off.
```

> **Важно:** отключение FileVault снимает защиту данных шифрованием при
> физическом доступе к диску. На ноутбуках и хостах с чувствительными данными
> сохраните FileVault и используйте `authrestart` для запланированных работ.
> Пример в этом репозитории не предписывает отключать шифрование без
> самостоятельной оценки рисков.

## 5. Питание

Проверенные настройки:

```sh
sudo pmset -a autorestart 1  # запуск после сбоя питания
sudo pmset -a sleep 0        # не засыпать
sudo pmset -a disksleep 0
pmset -g custom
```

`autorestart` отвечает за запуск оборудования после сбоя питания; LaunchDaemon
отвечают за последующее восстановление программного стека.

## 6. Установка

Примеры обезличены: пользователь `admin`, том `Data`, адрес `192.0.2.10` и
домен `opennotebook.example.local` нужно заменить на собственные. Значение
`CHANGE_ME_VOLUME_UUID` — на Volume UUID внешнего диска (`diskutil info`).

1. Установите основную версию агента в `/Users/admin/triage-agent` и заполните
   `config.env` по `config.env.example`.
2. Скопируйте модели на внутренний диск:

   ```sh
   mkdir -p /Users/admin/.ollama/models
   rsync -a /Volumes/Data/ollama/models/ /Users/admin/.ollama/models/
   ```

3. Измените пользователя, пути, Volume UUID, DNS-имя и IP в каталоге
   `deploy/boot-autostart/`.
4. Проверьте синтаксис:

   ```sh
   zsh -n deploy/boot-autostart/install-system-daemons.sh
   sh -n deploy/boot-autostart/run-ollama.sh
   plutil -lint deploy/boot-autostart/plists/*.plist
   ```

5. Зарегистрируйте системные службы:

   ```sh
   sudo /bin/zsh deploy/boot-autostart/install-system-daemons.sh
   ```

Установщик создаёт резервную копию предыдущих plist и сценариев, отключает
пользовательские дубли, устанавливает файлы и проверяет регистрацию каждой
службы. Перед обновлением он ждёт завершения активного разбора алерта.

## 7. Проверка без повторной перезагрузки

```sh
launchctl print system/sh.brew.ollama
launchctl print system/sh.triage-agent.triage
lsof -nP -iTCP:11434 -sTCP:LISTEN
curl -fsS http://127.0.0.1:11434/api/tags
curl -k -L -o /dev/null -w 'HTTP %{http_code}\n' https://opennotebook.example.local/
```

Между пятиминутными проходами `sh.triage-agent.triage` имеет состояние
`not running` и последний код `0`: это нормально. Постоянный процесс для
`StartInterval` не требуется. Ответ панели `307` без `-L` означает штатное
перенаправление; итоговый ответ после перехода должен быть `200`.

## 8. Контрольная обычная перезагрузка

1. Убедитесь, что FileVault не потребует предзагрузочный пароль.
2. Выполните `sudo reboot`.
3. **Не входите в macOS.**
4. С другого устройства проверяйте панель через 1, 2, 4 и 6 минут.
5. После проверки убедитесь, что Ollama отвечает и планировщик выполнил проход
   очереди IRIS.

Полезная диагностика после входа:

```sh
log show --last boot --style compact \
  --predicate 'eventMessage CONTAINS "System Policy: ollama"'
log show --last boot --style compact \
  --predicate 'process == "launchd" && eventMessage CONTAINS "sh.brew.ollama"'
```

Отсутствие строк `System Policy ... deny` в первом запросе означает, что
повторного отказа TCC нет. Сообщения `Could not find job` в пользовательском
домене после отключения старого LaunchAgent не являются ошибкой системной
службы: проверяйте именно `launchctl print system/<label>`.

## 9. Журналы и восстановление

| Журнал в примере | Содержимое |
|---|---|
| `/var/log/cyberanalyst-storage.log` | Монтирование внешнего хранилища |
| `/Users/admin/triage-agent/logs/ollama-system.log` | Запуск и ошибки Ollama |
| `/Users/admin/triage-agent/logs/launchd-*.log` | Запуски планировщика триажа |
| `/Users/admin/triage-agent/logs/run.log` | Разборы алертов и кейсов |
| `/Users/admin/open-notebook-stack.log` | Восстановление Podman и панели |

Если панель не открывается, сначала проверьте время монтирования хранилища,
затем состояние Podman и HTTP. Если Ollama запускается только после входа,
проверьте, что `OLLAMA_MODELS` указывает на внутренний диск, а не на
`/Volumes/...`.

## 10. Публикация и безопасность

В репозиторий не включаются `config.env`, модели, mapping псевдонимов, реальные
UUID дисков, внутренние DNS-имена, IP-адреса или имена учётных записей владельца.
Публичные plist и сценарии являются шаблонами: перед запуском их необходимо
адаптировать и проверить.
