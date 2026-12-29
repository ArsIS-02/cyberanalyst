# Чат-бот DFIR IRIS на локальной модели (Ollama)

Как подключить встроенного case-chat-бота IRIS к локальной LLM и какие грабли
при этом лежат на дорожке. Лаборатория: IRIS v3.0.0-beta.27, бэкенд
`ghcr.io/dfir-iris/iris-backend:v3.0.0-beta.27`, локальная модель
`qwen2.5:14b-instruct` на Ollama (MacMiniM2).

## Настройки сервера

`PUT /api/v2/manage/server/settings` (нужен ключ администратора):

```json
{
  "chatbot_enabled": true,
  "chatbot_provider": "ollama",
  "chatbot_model": "qwen2.5:14b-instruct",
  "chatbot_base_url": "http://<ollama-host>:11434",
  "chatbot_redact_ips": true,
  "chatbot_redact_emails": true,
  "chatbot_allow_auto_approve_write_tools": false
}
```

Проверка: `GET /api/v2/manage/server/settings` — те же ключи; фронтенд-ручка
`runtime-config` должна показать `enabled: true, provider_available: true`.
Адаптер Ollama бэкенда ходит в `{base_url}/api/chat`.

## Грабля №1: Socket.IO и число gunicorn-воркеров

**Симптом:** чат «думает» бесконечно, уведомления не приходят, в консоли
браузера и в логах флуд `GET /socket.io/... 400 "Invalid session"`.

**Причина:** gunicorn по умолчанию запускается с `-w 4`. Сессии Socket.IO
(чат-бот, уведомления) хранятся в памяти конкретного воркера. Handshake
попадает на воркер 1, следующий polling-запрос — на воркер 2, где этой
сессии нет → 400. Sticky sessions на уровне nginx не спасает: распределение
происходит на accept() у мастера gunicorn. Websocket-апгрейд ломается так же.

**Лечение** (без пересборки образа): параметризовать `-w` и поставить 1.

1. Извлечь `iris-entrypoint.sh` из контейнера, заменить `-w 4` на
   `-w "${GUNICORN_WORKERS:-4}"` (дефолт не меняет поведение).
2. Подложить файл обратно через bind-mount в `docker-compose.yml` (сервис app):

   ```yaml
   environment:
     - GUNICORN_WORKERS=1   # socket.io-сессии per-worker, см. docs/iris-chatbot.md
   volumes:
     - ./overlay/iris-entrypoint.sh:/iriswebapp/iris-entrypoint.sh:ro,z
   ```

3. `podman-compose up -d app`.

Gevent-воркер (`GeventWebSocketWorker`, `--worker-connections 1000`) остаётся
конкурентным — для лаборатории (один админ + агент) производительности
хватит с запасом. Для многопользовательского деплоя нужен настоящий sticky
load balancer перед каждым воркером или внешнее хранилище сессий.

## Грабля №2: авторизация сокета

`/chat` namespace принимает **только** сессионную cookie (как браузер) или
JWT access-токен в `auth={"token": ...}`. API-ключ (machine-ключ учётки) —
не JWT: `validate_auth_token` требует `type=access` и живую серверную сессию,
поэтому сокет с API-ключом отклоняется (400).

Как получить JWT программно:

1. `POST /api/v2/auth/login` с JSON `{"username", "password"}` →
   `tokens.access_token` (живёт `ACCESS_TOKEN_EXPIRES_MINUTES`, по умолчанию
   15 минут; пригодится `refresh_token`).
2. Подключаться к Socket.IO с `auth={"token": access_token}`.

Тонкость: `/login` с заголовком `Authorization: Bearer <api-key>` считает
вас уже аутентифицированным и **не выдаёт токены** — для логина не шлите
API-ключ.

Скрипт рабочего диалога: `scripts/iris_chat_hello.py`
(логин → access token → Socket.IO `/chat` → сообщение → стрим ответа).
Пароль учётки бота читается из `~/.cyberanalyst/iris_chatbot_pass` (chmod 600),
ключи — из окружения `TB_IRIS_URL`/`TB_IRIS_KEY`.

## Грабля №3: нет вкладки Chat в UI

В сборке фронтенда beta.27 маршрут чат-бота в war room не зарегистрирован
(чанк есть, в манифесте нет; вкладки Chat нет в навигации). Директ-URL
`/war-rooms/<id>/chat` отдаёт обычный Stream. Чат при этом работает на
бэкенде (см. скрипт выше) — это дефект именно фронтенд-сборки. Сообщения,
отправленные в Stream, боту не достаются.

## Первый контакт (факт из лаборатории, 2026-12-29)

После фикса воркеров бот на qwen2.5:14b ответил на первый вопрос за ~2 минуты
(загрузка модели + генерация), честно описал себя как AI-помощника IRIS и
не стал выдумывать число открытых алертов, т.к. соответствующий
MCP-инструмент ему не был представлен. Вывод: system prompt/выдача
инструментов — отдельный тюнинг, без него бот не пользуется `iris_alerts_list`.

Бюджеты токенов сервера работают: `user_budget` 500k/день на пользователя,
`org_budget` 10M; расход виден в событии `assistant_end.usage`.

## Грабля №4: протухший JWT и молчаливый ретрай сокета

**Симптом:** страница `/chat` открывается, сообщения отрисовываются в UI,
но бот молчит; диалог не появляется в БД; в логах nginx websocket 101
каждые ~2 секунды (бесконечный ретрай); другие страницы IRIS работают.

**Причина:** HTTP-запросы SPA идут по сессионной cookie, а сокет `/chat` —
по JWT access-токену (15 минут). SPA beta.27 не рефрешит токен перед
подключением сокета: после истечения токена connect отклоняется сервером,
клиент молча переподключается. Пользователь видит «живой» интерфейс
и непонятное молчание бота. Диагностический признак: ни одного POST
`/socket.io` polling-запроса и цикл `101` в access-логе nginx.

**Лечение:** выйти и войти заново (logout/login) — свежий access-токен,
сокет поднимается с первой попытки. Ответ бота приходит за ~1–2 минуты
(qwen2.5:14b на MacMiniM2). Фронтендская правка (рефреш токена перед
socket connect) — на будущее.

**Mitigation в лаборатории** (пока фронт не починен): патчем
`overlay/configuration.py` (bind-mount в compose) `ACCESS_TOKEN_EXPIRES_MINUTES`
поднят со штатных 15 минут до **720 (12 ч)** — перелогин раз в 12 часов вместо
каждые 15 минут. Проверено: `exp` свежего токена = 720 минут.

**Факт проверки:** ре-логин администратора → сообщение «отвечай» →
conversation создался (user_id=1), ответ бота за 80 с.
