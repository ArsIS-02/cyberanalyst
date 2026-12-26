#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Локальный триаж-агент IRIS — лаборатория example.com.

Пайплайн: IRIS (открытые алерты) -> база знаний -> Ollama (qwen2.5) -> вердикт + решение.
Режимы работы (config.env: AUTO_CLOSE=1):
  - угрозы нет и факты полные -> вердикт комментарием и АВТОЗАКРЫТИЕ алерта;
  - факты неполные/подозрительно -> комментарий «ТРЕБУЕТСЯ РАЗБОР» БЕЗ итогового
    вердикта, алерт остаётся открытым для администратора.
Жёсткие предохранители (в коде, не на совести модели):
  - severity >= 4 автоматически НЕ закрывается никогда;
  - IOC/blacklist-совпадения (внешние адреса) автоматически НЕ закрываются;
  - решение принимается только при явном маркере «РЕШЕНИЕ: ЗАКРЫТЬ» в ответе
    модели; любой другой/невнятный ответ трактуется как эскалация.
Работает под сервисным пользователем IRIS «Кибераналитик» (cyberanalyst).

Использование:
    python3 triage.py            # обработать новые открытые алерты
    python3 triage.py <id>       # обработать конкретный алерт (даже закрытый, для теста)
    python3 triage.py --dry-run  # без публикации комментария и без закрытия
"""
import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KNOWLEDGE_DIR = os.path.join(BASE_DIR, "knowledge")
HISTORY_DIR = os.path.join(KNOWLEDGE_DIR, "history")
STATE_FILE = os.path.join(BASE_DIR, "processed.json")
DRAFT_MARK = "[Кибераналитик]"

# ----------------------------------------------------------------- конфиг


def load_config():
    cfg = {}
    with open(os.path.join(BASE_DIR, "config.env")) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg


CFG = load_config()
IRIS_URL = CFG["IRIS_URL"].rstrip("/")
IRIS_KEY = CFG["IRIS_KEY"]
AUTO_CLOSE = CFG.get("AUTO_CLOSE", "0") == "1"
OLLAMA_URL = CFG.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")
OLLAMA_MODEL = CFG.get("OLLAMA_MODEL", "qwen2.5:7b-instruct")

# Автозакрытие запрещено для severity из этого множества (IRIS: 4 high, 5 critical)
NO_AUTOCLOSE_SEVERITIES = {4, 5}

# ----------------------------------------------------------------- утилиты


def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} {msg}"
    print(line)
    os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)
    with open(os.path.join(BASE_DIR, "logs", "triage.log"), "a") as f:
        f.write(line + "\n")


def iris_get(path):
    req = urllib.request.Request(
        IRIS_URL + path, headers={"Authorization": "Bearer " + IRIS_KEY})
    return json.load(urllib.request.urlopen(req, timeout=30))


def iris_post_comment(alert_id, text):
    req = urllib.request.Request(
        f"{IRIS_URL}/api/v2/alerts/{alert_id}/comments",
        data=json.dumps({"comment_text": text}).encode(),
        headers={"Authorization": "Bearer " + IRIS_KEY,
                 "Content-Type": "application/json"},
        method="POST")
    return urllib.request.urlopen(req, timeout=30)


def iris_close_alert(alert_id):
    """Закрытие алерта: status 6 (Closed) / resolution 6, снятие владельца."""
    req = urllib.request.Request(
        f"{IRIS_URL}/api/v2/alerts/{int(alert_id)}",
        data=json.dumps({"alert_status_id": 6,
                         "alert_resolution_status_id": 6,
                         "alert_owner_id": -1}).encode(),
        headers={"Authorization": "Bearer " + IRIS_KEY,
                 "Content-Type": "application/json"},
        method="PUT")
    return urllib.request.urlopen(req, timeout=30)


def parse_decision(draft):
    """Извлечь решение из ответа модели.

    Возвращает ('close', текст_вердикта) или ('escalate', причина).
    Маркер ищется строго; невнятный ответ -> эскалация (безопасная сторона).
    """
    # модель любит оборачивать маркер в markdown — чистим перед разбором
    cleaned = draft.replace("*", "").replace("#", "").replace("`", "")
    m = re.search(r"РЕШЕНИЕ\s*:\s*(ЗАКРЫТЬ|ЭСКАЛАЦИЯ)\s*[—\-:]?\s*(.*)$",
                  cleaned.strip(), re.S)
    if not m:
        return "escalate", "модель не дала явного решения (маркер не найден)"
    kind = m.group(1)
    tail = (m.group(2) or "").strip()
    if kind == "ЗАКРЫТЬ":
        verdict = cleaned[:m.start()].strip()
        return "close", verdict
    return "escalate", tail or "модель указала эскалацию без пояснения"


def ioc_in_alert(a):
    """Грубая проверка на внешний IOC: не RFC1918/loopback адреса в полях."""
    text = json.dumps(a.get("alert_source_content") or {}, default=str)
    for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text):
        parts = m.group(1).split(".")
        if parts[0] in ("10", "127", "192", "172"):
            continue  # RFC1918/loopback грубо (172.16-31 — лаба)
        return m.group(1)
    return None


def load_knowledge():
    """Читает файлы базы знаний (кроме history) одним текстом."""
    parts = []
    for name in ("hosts.md", "verdict_template.md", "patterns.md"):
        p = os.path.join(KNOWLEDGE_DIR, name)
        if os.path.exists(p):
            with open(p) as f:
                parts.append(f"### {name}\n" + f.read().strip())
    # индекс статей HomeWiki (что вообще есть в вики)
    # историю вердиктов и индекс вики в промпт НЕ подаём: модель копирует
    # структуру старых примеров (включая ошибочные) — самоотравление контекста.
    return "\n\n".join(parts)


# --------------------------------------------------------------- SOC skills

SKILLS_DIR = os.path.join(KNOWLEDGE_DIR, "skills")


SKILL_HINTS = [
    # (регулярка по запросу, навык, бонус) — якоря под таксономию наших детектов
    (r"карантин|quarantine|xattr", "hunting-for-living-off-the-land-binaries", 12),
    (r"/dev/tcp|pty\.spawn|обратная оболочка|reverse", "analyzing-command-and-control-communication", 12),
    (r"sudo|аутентификац|брутфорс|lockout|неудачная попытка", "detecting-anomalous-authentication-patterns", 8),
    (r"ioc|индикатор|blacklist|trafficlens", "analyzing-indicators-of-compromise", 10),
    (r"selinux|avc|auditd|audit", "analyzing-linux-audit-logs-for-intrusion", 10),
    (r"plist|автозагрузк|persistence", "analyzing-persistence-mechanisms-in-linux", 10),
    (r"powershell|encoded", "hunting-for-anomalous-powershell-execution", 10),
    (r"dns|tunnel", "detecting-command-and-control-over-dns", 8),
    (r"контейнер|container", "detecting-container-escape-attempts", 6),
    # --- новые паттерны (27.12.2026) ---
    (r"временного каталога|/tmp/|/var/tmp|execve", "detecting-privilege-escalation-attempts", 8),
    (r"encodedcommand|frombase64|обфускац|деобфускац", "deobfuscating-powershell-obfuscated-malware", 12),
    (r"script.?block|4104|pwsh", "detecting-suspicious-powershell-execution", 8),
    (r"usb|накопител|iphone|ipad|мобильное устройство", "analyzing-usb-device-connection-history", 12),
    (r"4625|4624|4688|4720|4728|rdp|брутфорс.*window", "extracting-windows-event-logs-artifacts", 10),
    (r"4697|7045|служб|service.*install", "hunting-for-persistence-mechanisms-in-windows", 10),
    (r"4698|планировщик|schtasks|cron", "hunting-for-scheduled-task-persistence", 10),
    (r"run.?key|sysmon|реестр", "hunting-for-registry-run-key-persistence", 8),
    (r"шторм|storm|усталост|шумн|3\+ раза", "implementing-alert-fatigue-reduction", 8),
    (r"sigma|детект.*правил", "building-detection-rules-with-sigma", 6),
]


def skills_search(query_text, top=1, max_chars=1800):
    """Поиск плейбука SOC по библиотеке навыков (Anthropic-Cybersecurity-Skills).

    Скоринг по name+description (без тела) — корпус однородно-релевантный,
    шанс шумного попадания ниже, чем у wiki RAG. Возвращает тело лучшего
    SKILL.md, урезанное до max_chars, или пустую строку.
    """
    if not os.path.isdir(SKILLS_DIR):
        return ""
    tokens = {t.lower().strip("-:()=.,|'\"")
              for t in re.split(r"[\s/|]+", query_text)}
    tokens = {t for t in tokens if len(t) >= 4 and t not in STOPWORDS}
    # техники ATT&CK вида T1234(.001) — сильный сигнал
    techs = {t.lower() for t in tokens if re.match(r"t\d{4}", t)}
    hints = {}
    for rx, skill_name, bonus in SKILL_HINTS:
        if re.search(rx, query_text, re.I):
            hints[skill_name] = bonus
    best = (0, None, "")
    for name in os.listdir(SKILLS_DIR):
        p = os.path.join(SKILLS_DIR, name, "SKILL.md")
        if not os.path.exists(p):
            continue
        try:
            with open(p) as f:
                text = f.read()
        except OSError:
            continue
        head = text[:2500].lower()  # frontmatter + начало
        low = text.lower()
        score = sum(head.count(tok) for tok in tokens)
        score += 5 * sum(low.count(t) for t in techs)
        score += hints.get(name, 0)
        if score > best[0]:
            best = (score, name, text)
    if best[0] < 6 or best[1] is None:
        return ""
    return f"--- плейбук {best[1]} ---\n" + best[2][:max_chars]


# --------------------------------------------------------------- wiki RAG

WIKI_DIR = os.path.join(KNOWLEDGE_DIR, "wiki")
STOPWORDS = {
    "macos", "system", "count", "сводка", "раз", "сутки", "для", "или",
    "при", "это", "как", "все", "его", "нет", "the", "and",
}


def wiki_search(query_text, top=2, per_article=1500):
    """Ключевой поиск по статьям HomeWiki: токены >=4 символов, частотный скоринг."""
    if not os.path.isdir(WIKI_DIR):
        return ""
    tokens = {t.lower().strip("-:()=.,|'\"")
              for t in re.split(r"[\s/|]+", query_text)}
    tokens = {t for t in tokens if len(t) >= 4 and t not in STOPWORDS}
    if not tokens:
        return ""
    scored = []
    for fn in os.listdir(WIKI_DIR):
        if not fn.endswith(".md") or fn == "_index.md":
            continue
        p = os.path.join(WIKI_DIR, fn)
        try:
            with open(p) as f:
                text = f.read()
        except OSError:
            continue
        low = text.lower()
        score = sum(low.count(tok) for tok in tokens)
        if score:
            scored.append((score, fn, text))
    scored.sort(reverse=True)
    out = []
    for score, fn, text in scored[:top]:
        if score < 4:
            break  # слабое частотное совпадение — нерелевантно, не засоряем контекст
        out.append(f"--- статья вики: {fn} ---\n" + text[:per_article])
    return "\n\n".join(out)


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"drafted": []}


def save_state(st):
    st["drafted"] = st["drafted"][-500:]
    with open(STATE_FILE, "w") as f:
        json.dump(st, f)

# ----------------------------------------------------------------- IRIS


def open_alerts(span=80):
    d = iris_get("/api/v2/alerts?sort=desc&order_by=alert_id&per_page=1")
    maxid = d["data"][0]["alert_id"]
    out = []
    for i in range(max(1, maxid - span), maxid + 1):
        try:
            a = iris_get(f"/api/v2/alerts/{i}")
        except urllib.error.HTTPError:
            continue
        if a.get("alert_status_id") == 6:
            continue
        out.append(a)
    return out


def trim_alert(a, limit=5000):
    """Компактный JSON алерта для промпта."""
    keep = {k: a.get(k) for k in (
        "alert_id", "alert_title", "alert_severity_id", "alert_status_id",
        "alert_creation_time", "alert_source", "alert_source_ref",
        "alert_source_event_time", "alert_note")}
    src = a.get("alert_source_content")
    if src:
        if isinstance(src, str):
            try:
                src = json.loads(src)
            except Exception:
                pass
        keep["source_event"] = src
    s = json.dumps(keep, ensure_ascii=False, default=str)
    return s[:limit]

# ----------------------------------------------------------------- Ollama

YEKT = datetime.timezone(datetime.timedelta(hours=5))

# Канонический маппинг хостов (sync с knowledge/hosts.md!) —
# подставляется скриптом, модель IP не придумывает.
HOSTS = {
    "host-monitor": ("192.0.2.137", "сервер мониторинга (Graylog, Caddy)"),
    "host-edr": ("192.0.2.55", "Wazuh 5.0, HomeRepo"),
    "host-rpi": ("192.0.2.149", "Raspberry Pi"),
    "host-smb": ("192.0.2.56", "SMB-сервер"),
    "host-services": ("192.0.2.210", "РЕД ОС, сервисы"),
    "server": ("192.0.2.50", "РЕД ОС, сервисы"),
    "wazuh": ("192.0.2.117", "Wazuh-площадка"),
    "host-edr2": ("192.0.2.37", "Wazuh-площадка"),
    "host-linux-pc": ("192.0.2.145", "рабочая станция владельца, выключается"),
    "edge-router": ("192.0.2.1", "роутер, WAN 203.0.113.10"),
    "dc": ("192.0.2.254", "AD DS dc.example.local"),
    "host-win11-pc": ("192.0.2.147", "Windows 11, выключается ~20:00"),
    "host-console": ("192.0.2.3", "консоль владельца (Kimi desktop, triage-агент)"),
    "host-office": ("198.51.100.6 (VPN)", "офисная машина, постоянно в VPN"),
    "host-laptop": ("192.0.2.5 (дома) / VPN", "ноутбук, кочует дом↔офис"),
}


def canonical_host(raw):
    """'host-laptop' / 'host-office|wifi-guest' -> строка из HOSTS или None."""
    if not raw:
        return None
    key = str(raw).split("|")[0].strip().lower()
    key = key.replace("_", "-")
    for name, (ip, role) in HOSTS.items():
        if key == name or key.replace("-", "") == name.replace("-", ""):
            return f"{name} — {ip}, {role}"
    return None


def to_yekt(ts):
    """ISO-строка UTC -> '25.12.2026 22:54:41 +05:00'. Ошибки не скрываем."""
    try:
        dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.astimezone(YEKT).strftime("%d.%m.%Y %H:%M:%S +05:00")
    except Exception:
        return f"{ts} (UTC, не распарсено)"


def extract_facts(a):
    """Детерминированный разбор алерта: факты считает скрипт, не модель."""
    lines = [f"ID алерта: {a.get('alert_id')}",
             f"Правило: {a.get('alert_title')}",
             f"Важность (severity id): {a.get('alert_severity_id')}",
             f"Дата регистрации: {to_yekt(str(a.get('alert_creation_time', '')))}"]
    src = a.get("alert_source_content")
    if isinstance(src, str):
        try:
            src = json.loads(src)
        except Exception:
            src = None
    if isinstance(src, dict):
        if src.get("timestamp"):
            lines.append(f"Время сработки: {to_yekt(src['timestamp'])}")
        host_raw = src.get("key") or (src.get("fields") or {}).get("host")
        canon = canonical_host(host_raw)
        if canon:
            lines.append(f"Хост (канонически, из справочника): {canon}")
        elif host_raw:
            lines.append(f"Хост: {host_raw} (НЕ найден в справочнике — IP не выдумывать)")
        fields = src.get("fields") or {}
        if isinstance(fields, dict):
            for k, v in fields.items():
                v = str(v)
                if len(v) > 800:
                    v = v[:800] + "…"
                lines.append(f"поле {k}: {v}")
            user = fields.get("user") or fields.get("logon_id")
            if user:
                lines.append(f"Сеанс пользователя: {user}")
            else:
                lines.append("Сеанс пользователя: не применимо (системное событие)")
        else:
            lines.append("Сеанс пользователя: не определён (нет в данных алерта)")
        lines.append("Подтверждение владельца: не получено (черновик)")
        agg = src.get("aggregation_conditions") or {}
        if isinstance(agg, dict) and agg.get("count"):
            lines.append(f"Счётчик агрегации (объём за окно): {agg['count']}")
        replay = src.get("replay_info") or {}
        if isinstance(replay, dict) and replay.get("query"):
            lines.append(f"Запрос детекта: {replay['query'][:500]}")
            lines.append("ВНИМАНИЕ: запрос детекта — это шаблон правила, а НЕ наблюдаемый процесс. Факты брать только из полей выше.")
    return "\n".join(lines)


SYSTEM_PROMPT = """Ты — автономный SOC-аналитик лаборатории example.com по имени Кибераналитик. По алерту DFIR IRIS ты готовишь итоговый вердикт и РЕШЕНИЕ: закрыть алерт или эскалировать администратору.

ЖЁСТКИЕ ПРАВИЛА:
1. Используй ТОЛЬКО факты из блока «РАЗОБРАННЫЕ ФАКТЫ» и базы знаний. Запрещено выдумывать хосты, IP, процессы, пользователей, время, подтверждения владельца.
2. IP-адрес хоста бери ТОЛЬКО из строки «Хост (канонически…)». Если её нет — пиши «IP не определён (хост не в справочнике)».
3. Время уже переведено в +05:00 скриптом — копируй как есть, ничего не пересчитывай.
4. Чего нет в данных — помечай: «не определено (нет в данных алерта)».
5. Для системных событий (роутер, Linux-серверы, демоны, ядро, auditd) сеанс пользователя — «не применимо (системное событие)». GUI-сеанс указывай только если пользователь есть в полях алерта.
6. Отказ (denied) средства защиты ≠ обход: если событие — блокировка (SELinux denied, lockout, blocked), пиши «действие отражено, нарушение не состоялось».
7. Стиль — строго по шаблону вердикта из базы знаний: связный нарративный протокол SOC (1-2 абзаца), без markdown-заголовков и таблиц. Заверши тремя оценками:
   - угроза: да/нет — обоснование
   - инцидент: регистрируется/не регистрируется — обоснование
   - нарушение пользователя: есть/нет/требуется уточнение — обоснование
8. Пиши по-русски, вердикт до 200 слов.
9. Паттерны из разделов «Активность владельца (подтверждена)», «Учебные/плановые активности», «Активность AI-агента Kimi» файла patterns.md — это ПОСТОЯННОЕ подтверждение владельца. Повторное подтверждение по каждому событию не требуется: если процесс, аргументы, хост и пользователь точно совпадают с таким паттерном — считай событие подтверждённым и закрывай. Требуй уточнения владельца только когда событие НЕ совпадает ни с одним паттерном.
10. База знаний и материалы HOMеWIKI — СПРАВОЧНЫЙ контекст. Запрещено копировать их тексты, заголовки, ссылки и структуру (разделы «Материалы из HOMеWIKI», «Автоматизация и обновление», «Примечание» и т.п.) в ответ. Ответ содержит ТОЛЬКО вердикт, три оценки и строку РЕШЕНИЕ.

РЕШЕНИЕ (последняя строка ответа, строго одна из форм):
«РЕШЕНИЕ: ЗАКРЫТЬ» — только если ВСЕ условия сразу: событие точно совпадает с паттернами из базы знаний (подтверждённая активность владельца/плановые работы/операционный шум/отражённая средствами защиты попытка без последствий), фактов достаточно, все три оценки = угрозы нет.
«РЕШЕНИЕ: ЭСКАЛАЦИЯ — <короткая причина, что именно проверить администратору>» — во ВСЕХ остальных случаях: внешние IOC-адреса, неизвестные хосты/процессы/пользователи, нехватка фактов, хоть какая-то неуверенность. В случае эскалации вердикт пиши как ГИПОТЕЗУ, без итоговых выводов об отсутствии угрозы.

ПРИМЕР ПРАВИЛЬНОГО ОТВЕТА (формат обязателен):

Сработка правила «LNX - Неудачная попытка sudo» на АРМ host-smb (192.0.2.56) 26.12.2026 15:24:12 +05:00 в сеансе администратора лаборатории (SSH с host-console, 192.0.2.3). Причина — единичная ошибка ввода пароля при плановых работах администратора; всплесков и повторов нет, источник — доверенный хост из справочника. Ключевой процесс — sudo, родительский — sshd. Подозрительной активности нет.
угроза: нет — легитимная административная активность с доверенного хоста.
инцидент: не регистрируется — воздействия на CIA не выявлено.
нарушение пользователя: нет — ошибка ввода при плановых работах.
РЕШЕНИЕ: ЗАКРЫТЬ"""


def ollama_generate(prompt):
    body = {
        "model": OLLAMA_MODEL,
        "system": SYSTEM_PROMPT,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2, "num_ctx": 8192},
    }
    req = urllib.request.Request(
        OLLAMA_URL + "/api/generate",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST")
    d = json.load(urllib.request.urlopen(req, timeout=600))
    return d.get("response", "").strip()

# ----------------------------------------------------------------- основной поток


RULES = []


RULES_FILE = os.path.join(KNOWLEDGE_DIR, "autoclose_rules.json")


def load_autoclose_rules():
    """Детерминированные whitelist-правила автозакрытия (JSON).

    Формат: [{"name": ..., "title_re": ..., "fields_re": ...}, ...]
    Правило срабатывает, если title_re совпал с заголовком алерта, а
    fields_re — с JSON исходных полей (alert_source_content).
    """
    if not os.path.exists(RULES_FILE):
        return []
    with open(RULES_FILE) as f:
        return json.load(f)


def match_autoclose_rule(a, rules):
    """Вернуть имя сработавшего правила или None."""
    title = a.get("alert_title", "")
    fields = json.dumps(a.get("alert_source_content") or {},
                        ensure_ascii=False, default=str)
    for r in rules:
        if re.search(r["title_re"], title, re.I) and \
           re.search(r["fields_re"], fields, re.I):
            return r["name"]
    return None


def strip_marker(draft):
    """Убрать строку РЕШЕНИЕ из вердикта (для публикации)."""
    cleaned = draft.replace("*", "").replace("#", "").replace("`", "")
    return re.sub(r"\n*РЕШЕНИЕ\s*:.*$", "", cleaned.strip(), flags=re.S).strip()


def process_alert(a, knowledge, dry_run=False, force=False):
    aid = a["alert_id"]
    title = a.get("alert_title", "?")
    severity = a.get("alert_severity_id")
    # параллельные экземпляры (launchd + ручной) могли уже обработать алерт —
    # не тратим генерацию и не дублируем комментарии
    if not force and a.get("alert_status_id") not in (None, 2):
        log(f"алерт {aid}: уже закрыт/в работе (status {a.get('alert_status_id')}) — пропуск")
        return "пропуск"
    log(f"алерт {aid}: {title} — генерация вердикта ({OLLAMA_MODEL})")
    facts = extract_facts(a)
    # wiki RAG выключен: частотный поиск приносит нерелевантные статьи,
    # и модель копирует их структуру в вердикт. Контекст — только база знаний.
    wiki_hits = ""
    wiki_block = ("\n\nСПРАВОЧНО — НЕ ВКЛЮЧАТЬ В ОТВЕТ. Материалы HOMеWIKI:\n" + wiki_hits
                  if wiki_hits else "")
    skill_hit = skills_search(title + " " + facts)
    skill_block = ("\n\nПЛЕЙБУК SOC (методическая справка, стиль вердикта не менять):\n" + skill_hit
                   if skill_hit else "")
    prompt = (
        "БАЗА ЗНАНИЙ ЛАБОРАТОРИИ (справочно, не копировать в ответ):\n" + knowledge + wiki_block +
        "\n\nРАЗОБРАННЫЕ ФАКТЫ (посчитаны скриптом, использовать как есть):\n" + facts +
        skill_block +
        "\n\nИСХОДНЫЙ JSON АЛЕРТА (справочно):\n" + trim_alert(a) +
        "\n\nПодготовь вердикт по шаблону и вынеси РЕШЕНИЕ. Ответ должен ЗАКАНЧИВАТЬСЯ строкой"
        " «РЕШЕНИЕ: ЗАКРЫТЬ» или «РЕШЕНИЕ: ЭСКАЛАЦИЯ — <причина>». Никаких разделов после неё."
    )
    t0 = datetime.datetime.now()
    draft = ollama_generate(prompt)
    dt = (datetime.datetime.now() - t0).total_seconds()
    log(f"алерт {aid}: ответ модели за {dt:.0f} с")

    decision, payload = parse_decision(draft)
    if decision == "escalate" and "маркер не найден" in payload:
        # второй проход: просим у модели только решение по уже написанному вердикту
        log(f"алерт {aid}: маркер не найден — второй проход (решение одной строкой)")
        t1 = datetime.datetime.now()
        second = ollama_generate(
            "ВЕРДИКТ АНАЛИТИКА:\n" + draft +
            "\n\nПо правилам из системного промпта ответь РОВНО ОДНОЙ строкой, без пояснений:"
            " «РЕШЕНИЕ: ЗАКРЫТЬ» или «РЕШЕНИЕ: ЭСКАЛАЦИЯ — <короткая причина>».")
        dt += (datetime.datetime.now() - t1).total_seconds()
        decision2, payload2 = parse_decision(second)
        if "маркер не найден" not in payload2:
            decision, payload = decision2, payload2
            log(f"алерт {aid}: решение получено со второго прохода за {dt:.0f} с")
        else:
            payload = "модель дважды не дала явного решения (маркер не найден)"

    # Детерминированные whitelist-правила — сильнее решения модели.
    # Совпадение = постоянное подтверждение владельца, закрываем даже если
    # модель осторожничает. Публиковать будем текст вердикта модели.
    rule_hit = match_autoclose_rule(a, RULES)
    if rule_hit:
        log(f"алерт {aid}: whitelist-правило «{rule_hit}» — автозакрытие")
        decision, payload = "close", strip_marker(draft)

    # Жёсткие предохранители скрипта (поверх решения модели и правил)
    guard = []
    if decision == "close":
        if not AUTO_CLOSE:
            decision, guard = "escalate", ["AUTO_CLOSE=0 в config.env"]
        if severity in NO_AUTOCLOSE_SEVERITIES and not rule_hit:
            decision = "escalate"
            guard.append(f"severity {severity} — автозакрытие запрещено")
        ioc = ioc_in_alert(a)
        if ioc:
            decision = "escalate"
            guard.append(f"внешний адрес {ioc} — требуется проверка")

    if decision == "close":
        comment = (f"{DRAFT_MARK} Вердикт локального кибераналитика "
                   f"({OLLAMA_MODEL}), автозакрытие.\n\n{payload}")
        if not dry_run:
            iris_post_comment(aid, comment)
            iris_close_alert(aid)
            log(f"алерт {aid}: вердикт опубликован, алерт ЗАКРЫТ")
        else:
            log(f"алерт {aid}: (dry-run) был бы закрыт")
        outcome = "закрыт"
    else:
        reason = payload if isinstance(payload, str) else "; ".join(payload)
        if guard:
            reason = reason + " (предохранители: " + "; ".join(guard) + ")"
        comment = (f"{DRAFT_MARK} ТРЕБУЕТСЯ РАЗБОР администратора.\n"
                   f"Причина: {reason}\n\n"
                   f"Гипотеза модели (не итог):\n{draft}")
        if not dry_run:
            iris_post_comment(aid, comment)
            log(f"алерт {aid}: эскалация администратору ({reason[:80]})")
        else:
            log(f"алерт {aid}: (dry-run) эскалация ({reason[:80]})")
        outcome = "эскалация"

    os.makedirs(HISTORY_DIR, exist_ok=True)
    today = datetime.date.today().isoformat()
    with open(os.path.join(HISTORY_DIR, f"{today}.md"), "a") as f:
        f.write(f"\n\n## Алерт {aid} | {title}\n\n")
        f.write(f"- время обработки: {datetime.datetime.now().isoformat(timespec='seconds')}\n")
        f.write(f"- модель: {OLLAMA_MODEL}, генерация {dt:.0f} с\n")
        f.write(f"- исход: {outcome}{' (dry-run)' if dry_run else ''}\n")
        if guard:
            f.write(f"- предохранители: {'; '.join(guard)}\n")
        f.write("\n" + draft + "\n")
    return outcome


def recent_closed_alerts(hours=26, span=150, cap=20):
    """Алерты, закрытые за последние hours часов (скан последних span ID,
    как в iris_open.py — filter API этой версии IRIS нестабилен)."""
    d = iris_get("/api/v2/alerts?sort=desc&order_by=alert_id&per_page=1")
    maxid = d["data"][0]["alert_id"]
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(hours=hours)
    out = []
    for i in range(max(1, maxid - span), maxid + 1):
        try:
            a = iris_get(f"/api/v2/alerts/{i}")
        except Exception:
            continue
        if a.get("alert_status_id") != 6:
            continue
        upd = a.get("date_update")
        try:
            dt = datetime.datetime.fromisoformat(str(upd).replace("Z", ""))
        except (ValueError, TypeError):
            continue
        if dt >= cutoff:
            out.append((dt, a))
    out.sort(key=lambda x: x[0], reverse=True)
    return [a for _dt, a in out[:cap]]


def main():
    dry_run = "--dry-run" in sys.argv
    retro = "--recent-closed" in sys.argv
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    knowledge = load_knowledge()
    log(f"база знаний загружена ({len(knowledge)} символов)")
    global RULES
    RULES = load_autoclose_rules()
    log(f"whitelist-правил автозакрытия: {len(RULES)}")
    state = load_state()

    if retro:
        # ретроспектива: только dry-run, только уже закрытые алерты
        alerts = recent_closed_alerts()
        dry_run = True
    elif args:
        alerts = [iris_get(f"/api/v2/alerts/{int(x)}") for x in args]
    else:
        alerts = open_alerts()
    log(f"к обработке: {len(alerts)} алерт(ов)")

    force = "--force" in sys.argv or retro
    for a in alerts:
        aid = a["alert_id"]
        if not args and aid in state["drafted"]:
            log(f"алерт {aid}: черновик уже был — пропуск")
            continue
        try:
            process_alert(a, knowledge, dry_run=dry_run, force=force)
            state["drafted"].append(aid)
            save_state(state)
        except Exception as e:
            log(f"алерт {aid}: ОШИБКА {e}")


if __name__ == "__main__":
    main()
