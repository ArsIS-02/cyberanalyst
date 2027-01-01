#!/usr/bin/env python3
"""Ночная дистилляция: закрытые алерты IRIS → обучающий датасет для LoRA.

Схема:
  1. Берём закрытые алерты с финальными вердиктами (из IRIS API) за период
     с прошлого запуска (state в knowledge/distill/state.json).
  2. Псевдонимизируем факты: хосты/IP/домен/УЗ → нейтральные метки.
     Маппинг хранится ТОЛЬКО локально (knowledge/distill/mapping.json).
  3. Просим внешнюю модель-учителя (OpenAI-совместимый API) оценить разбор
     и выдать эталонный вердикт → пара (ввод, эталон) в dataset-*.jsonl.
  4. Датасет накапливается локально для ночных LoRA-сессий (MLX).

Без настроенного учителя шаг пропускается с логом — псевдонимизация
и выгрузка фактов всё равно отрабатывает (проверка маппинга).

Ключи config.env:
  DISTILL_TEACHER_BACKEND = gigachat | openai   (по умолчанию openai)

  Бэкенд gigachat (Freemium для физлиц, 365 млн ток./12 мес):
  GIGACHAT_CREDENTIALS  = Authorization key из личного кабинета Сбера
                          (НЕ коммитить, НЕ логировать)
  GIGACHAT_SCOPE        = GIGACHAT_API_PERS     (для физлиц)
  GIGACHAT_MODEL        = GigaChat              (Lite-семейство free-тарифа)
  TLS: корень НУЦ Минцифры берётся из
  knowledge/distill/certs/russian_trusted_chain.pem (не публикуется).

  Бэкенд openai (любой OpenAI-совместимый API):
  DISTILL_TEACHER_URL   = https://...api/v1
  DISTILL_TEACHER_KEY   = sk-...                (НЕ коммитить, НЕ логировать)
  DISTILL_TEACHER_MODEL = имя модели

  Общие:
  DISTILL_DAYS          = 7      (сколько дней истории брать при первом запуске)
  DISTILL_MAX_ALERTS    = 20     (лимит алертов за прогон — бережём free-квоту)
"""
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KNOWLEDGE_DIR = os.path.join(BASE_DIR, "knowledge")
DISTILL_DIR = os.path.join(KNOWLEDGE_DIR, "distill")
STATE_PATH = os.path.join(DISTILL_DIR, "state.json")
MAPPING_PATH = os.path.join(DISTILL_DIR, "mapping.json")
HOSTS_MD = os.path.join(KNOWLEDGE_DIR, "hosts.md")

LOCAL_TZ = timezone(timedelta(hours=5))  # Asia/Yekaterinburg


def log(msg):
    print(f"{datetime.now(LOCAL_TZ):%Y-%m-%d %H:%M:%S} {msg}", flush=True)


def load_config():
    cfg = {}
    path = os.path.join(BASE_DIR, "config.env")
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


# ----------------------------------------------------------- псевдонимизация
def load_mapping():
    if os.path.exists(MAPPING_PATH):
        with open(MAPPING_PATH, encoding="utf-8") as f:
            return json.load(f)
    return {"hosts": {}, "ips": {}, "users": {}, "domains": {}}


def save_mapping(m):
    with open(MAPPING_PATH, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=1, sort_keys=True)


def load_private_patterns():
    """Приватные паттерны из knowledge/distill/private_patterns.txt
    (в .gitignore, не публикуется). Формат строк: [тип:]значение,
    тип = host (по умолчанию), domain, user."""
    hosts, domains, users = set(), set(), set()
    private = os.path.join(DISTILL_DIR, "private_patterns.txt")
    if os.path.exists(private):
        for line in open(private, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind, _, value = line.partition(":")
            if value and kind in ("host", "domain", "user"):
                {"host": hosts, "domain": domains, "user": users}[kind].add(value)
            else:
                hosts.add(line)
    return hosts, domains, users


def candidate_hosts():
    """Имена хостов из knowledge/hosts.md (первая колонка таблиц + inline-code)
    + приватный список (реальные имена лаборатории — не коммитить)."""
    names = set()
    if os.path.exists(HOSTS_MD):
        text = open(HOSTS_MD, encoding="utf-8").read()
        for m in re.finditer(r"^\|\s*([A-Za-z0-9][A-Za-z0-9_.-]{2,})\s*\|", text, re.M):
            names.add(m.group(1))
        for m in re.finditer(r"`([A-Za-z0-9][A-Za-z0-9_.-]{2,})`", text):
            names.add(m.group(1))
    priv_hosts, _, _ = load_private_patterns()
    names |= priv_hosts
    names -= {"server", "host"}  # слишком общие слова — ломают семантику текста
    return sorted(names, key=len, reverse=True)  # сначала длинные имена


def pseudonymize(text, mapping):
    """Хосты/IP/домены/УЗ → нейтральные метки. Детерминированно по mapping."""
    for name in candidate_hosts():
        if name not in mapping["hosts"]:
            mapping["hosts"][name] = f"HOST-{len(mapping['hosts']) + 1}"
        # точка НЕ блокирует совпадение: ловим и FQDN (host.monitoring.test)
        text = re.sub(rf"(?<![A-Za-z0-9_-]){re.escape(name)}(?![A-Za-z0-9_-])",
                      mapping["hosts"][name], text, flags=re.IGNORECASE)
    def ip_repl(m):
        ip = m.group(0)
        if ip not in mapping["ips"]:
            mapping["ips"][ip] = f"IP-{len(mapping['ips']) + 1}"
        return mapping["ips"][ip]
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ip_repl, text)
    def ip6_repl(m):
        s = m.group(0)
        # не трогаем timestamp (T13:14:22) — IPv6 требует '::' или букву a-f
        if "::" not in s and not re.search(r"[a-f]", s, re.IGNORECASE):
            return s
        return "IP6-X"
    text = re.sub(r"\b(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}\b", ip6_repl, text,
                  flags=re.IGNORECASE)
    _, priv_domains, priv_users = load_private_patterns()
    for dom in sorted(priv_domains, key=len, reverse=True):
        if dom not in mapping["domains"]:
            mapping["domains"][dom] = "LAB-DOMAIN" if not mapping["domains"] \
                else f"DOMAIN-{len(mapping['domains']) + 1}"
        text = text.replace(dom, mapping["domains"][dom])
    for user in sorted(priv_users, key=len, reverse=True):
        if user not in mapping["users"]:
            mapping["users"][user] = f"USER-{len(mapping['users']) + 1}"
        text = re.sub(rf"(?<![A-Za-z0-9_/@-]){re.escape(user)}(?![A-Za-z0-9_-])",
                      mapping["users"][user], text, flags=re.IGNORECASE)
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "EMAIL-X", text)
    return text


# ----------------------------------------------------------------- IRIS API
def iris_get(cfg, path):
    req = urllib.request.Request(
        cfg["IRIS_URL"].rstrip("/") + path,
        headers={"Authorization": "Bearer " + cfg["IRIS_KEY"]})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def parse_ts(s):
    """ISO-строка IRIS (naive = UTC) → unix. Пустое/битое → 0."""
    if not s:
        return 0
    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except (ValueError, TypeError):
        return 0


def closed_alerts_since(cfg, since_ts, limit):
    """Закрытые алерты, обновлённые (закрытые) новее since_ts (unix, UTC)."""
    out = []
    page = 1
    while len(out) < limit:
        data = iris_get(cfg, f"/api/v2/alerts?alert_status_id=6&page={page}&per_page=50"
                             f"&sort=desc&order_by=date_update")
        items = data.get("data", data) if isinstance(data, dict) else data
        if not items:
            break
        for a in items:
            ts = parse_ts(a.get("date_update")) or parse_ts(a.get("alert_creation_time"))
            if ts > since_ts:
                out.append((ts, a))
                if len(out) >= limit:
                    break
        if len(items) < 50:
            break
        page += 1
    return sorted(out, key=lambda x: x[0])[:limit]


def closed_alerts_unprocessed(cfg, processed_ids, limit):
    """Закрытые алерты, которых ещё нет в датасетах (дедупликация по alert_id).

    Надёжнее курсора по timestamp: id монотонны, а датасеты — единый источник
    истины о том, что уже разобрано."""
    out = []
    page = 1
    while len(out) < limit:
        data = iris_get(cfg, f"/api/v2/alerts?alert_status_id=6&page={page}&per_page=50"
                             f"&sort=desc&order_by=date_update")
        items = data.get("data", data) if isinstance(data, dict) else data
        if not items:
            break
        for a in items:
            if a.get("alert_id") in processed_ids:
                continue
            ts = parse_ts(a.get("date_update")) or parse_ts(a.get("alert_creation_time"))
            if ts:
                out.append((ts, a))
            if len(out) >= limit:
                break
        if len(items) < 50:
            break
        page += 1
    return sorted(out, key=lambda x: x[0])


PROCESSED_FILE = Path(DISTILL_DIR) / "processed.json"


def load_processed_ids():
    ids = set()
    for p in sorted(Path(DISTILL_DIR).glob("dataset-*.jsonl")):
        for line in open(p, encoding="utf-8"):
            try:
                ids.add(json.loads(line).get("alert_id"))
            except Exception:
                continue
    if PROCESSED_FILE.exists():
        try:
            ids |= set(json.load(open(PROCESSED_FILE, encoding="utf-8")))
        except Exception:
            pass
    return ids


def save_processed_ids(ids):
    tmp = PROCESSED_FILE.with_suffix(".tmp")
    json.dump(sorted(i for i in ids if i is not None), open(tmp, "w"))
    os.replace(tmp, PROCESSED_FILE)


def alert_verdict(cfg, alert_id):
    data = iris_get(cfg, f"/api/v2/alerts/{alert_id}/comments")
    items = data.get("data", data) if isinstance(data, dict) else data
    # Ключи расширены: раньше узнавался только «вердикт», из-за чего
    # whitelist-автозакрытия и вердикты «Вердикт: …» из массового разбора
    # не попадали в обучение — дистилляция застревала с нулём записей.
    keys = ("вердикт", "не угроза", "инцидент", "автозакрытие",
            "легитимн", "лпс", "закрыто")
    for c in reversed(items or []):
        t = c.get("comment_text") or ""
        tl = t.lower()
        if len(t) >= 30 and any(k in tl for k in keys):
            return t
    return None


# --------------------------------------------------------------- учитель
TEACHER_SYSTEM = ("Ты — старший SOC-аналитик. Оцени разбор алерта и выдай "
                  "эталонный вердикт по тому же шаблону. Отвечай только JSON: "
                  "{\"score\": 0-10, \"issues\": \"...\", "
                  "\"reference_verdict\": \"...\"}")


def teacher_backend(cfg):
    return cfg.get("DISTILL_TEACHER_BACKEND", "openai").strip().lower()


def teacher_configured(cfg):
    if teacher_backend(cfg) == "gigachat":
        return bool(cfg.get("GIGACHAT_CREDENTIALS"))
    return bool(cfg.get("DISTILL_TEACHER_KEY") and cfg.get("DISTILL_TEACHER_URL")
                and cfg.get("DISTILL_TEACHER_MODEL"))


def ask_teacher(cfg, prompt):
    if teacher_backend(cfg) == "gigachat":
        return ask_teacher_gigachat(cfg, prompt)
    url = cfg["DISTILL_TEACHER_URL"].rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": cfg["DISTILL_TEACHER_MODEL"],
        "messages": [
            {"role": "system", "content": TEACHER_SYSTEM},
            {"role": "user", "content": prompt}],
        "temperature": 0.2,
        "max_tokens": 1200,
    }).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Authorization": "Bearer " + cfg["DISTILL_TEACHER_KEY"],
        "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        resp = json.load(r)
    return resp["choices"][0]["message"]["content"]


# ------------------------------------------------- учитель: GigaChat (Сбер)
# API: https://api.giga.chat/v1, OAuth: ngw.devices.sberbank.ru:9443/api/v2/oauth
# Токен живёт 30 минут — кэшируем на диске и перевыпускаем заранее.
GIGACHAT_API = "https://api.giga.chat/v1"
GIGACHAT_OAUTH = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
GC_CA_PATH = os.path.join(DISTILL_DIR, "certs", "russian_trusted_chain.pem")
GC_TOKEN_CACHE = os.path.join(DISTILL_DIR, ".gc_token.json")


def gc_ssl_context():
    if not os.path.exists(GC_CA_PATH):
        raise RuntimeError(
            f"нет {GC_CA_PATH} — положите цепочку Russian Trusted Root CA (НУЦ Минцифры)")
    return ssl.create_default_context(cafile=GC_CA_PATH)


def gc_token(cfg, ctx):
    now = time.time()
    if os.path.exists(GC_TOKEN_CACHE):
        try:
            with open(GC_TOKEN_CACHE, encoding="utf-8") as f:
                cache = json.load(f)
            if cache.get("expires_at", 0) - 120 > now:
                return cache["access_token"]
        except Exception:
            pass
    body = urllib.parse.urlencode(
        {"scope": cfg.get("GIGACHAT_SCOPE", "GIGACHAT_API_PERS")}).encode()
    req = urllib.request.Request(GIGACHAT_OAUTH, data=body, headers={
        "Authorization": "Basic " + cfg["GIGACHAT_CREDENTIALS"],
        "RqUID": str(uuid.uuid4()),
        "Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
        resp = json.load(r)
    # expires_at у Сбера приходит в миллисекундах
    expires = (resp.get("expires_at") or 0) / 1000.0 or now + 1700
    with open(GC_TOKEN_CACHE, "w", encoding="utf-8") as f:
        json.dump({"access_token": resp["access_token"],
                   "expires_at": expires}, f)
    os.chmod(GC_TOKEN_CACHE, 0o600)
    return resp["access_token"]


def ask_teacher_gigachat(cfg, prompt):
    ctx = gc_ssl_context()
    token = gc_token(cfg, ctx)
    body = json.dumps({
        "model": cfg.get("GIGACHAT_MODEL", "GigaChat"),
        "messages": [
            {"role": "system", "content": TEACHER_SYSTEM},
            {"role": "user", "content": prompt}],
        "temperature": 0.2,
        "max_tokens": 1200,
    }).encode()
    req = urllib.request.Request(GIGACHAT_API + "/chat/completions",
                                 data=body, headers={
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180, context=ctx) as r:
        resp = json.load(r)
    return resp["choices"][0]["message"]["content"]


# ------------------------------------------------------------------- main
def main():
    os.makedirs(DISTILL_DIR, exist_ok=True)
    cfg = load_config()
    for k in ("IRIS_URL", "IRIS_KEY"):
        if k not in cfg:
            log(f"нет {k} в config.env — выход")
            return 1

    state = {"last_ts": 0}
    if os.path.exists(STATE_PATH):
        state = json.load(open(STATE_PATH, encoding="utf-8"))
    days = int(cfg.get("DISTILL_DAYS", "7"))
    since = state["last_ts"] or int((datetime.now(timezone.utc) - timedelta(days=days)).timestamp())
    limit = int(cfg.get("DISTILL_MAX_ALERTS", "50"))
    # Ретро-режим: обучение на уже закрытых алертах.
    # --all  — вся история, обход назад от курсора state["retro_cursor"];
    # --days=N — окно вперёд от водяного знака (max(last_ts, окно)).
    retro = False
    retro_days = None
    for arg in sys.argv[1:]:
        if arg == "--all":
            retro = True
        elif arg.startswith("--days="):
            retro_days = int(arg.split("=", 1)[1])
        elif arg.startswith("--limit="):
            limit = int(arg.split("=", 1)[1])

    if retro:
        processed = load_processed_ids()
        alerts = closed_alerts_unprocessed(cfg, processed, limit)
        log(f"ретро: необработанных закрытых алертов (не в датасетах): {len(alerts)}")
    else:
        if retro_days is not None:
            since = max(state["last_ts"] or 0, int(
                (datetime.now(timezone.utc) - timedelta(days=retro_days)).timestamp()))
            log(f"окно {retro_days} дн. от водяного знака")
        alerts = closed_alerts_since(cfg, since, limit)
        log(f"закрытых алертов с {datetime.fromtimestamp(since, timezone.utc):%Y-%m-%d %H:%M}Z: {len(alerts)}")

    teacher_on = teacher_configured(cfg)
    if teacher_on:
        log(f"учитель: бэкенд {teacher_backend(cfg)}")
    else:
        log("учитель не настроен (DISTILL_TEACHER_* / GIGACHAT_CREDENTIALS) "
            "— только псевдонимизация и выгрузка")

    mapping = load_mapping()
    date_tag = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d")
    ds_path = os.path.join(DISTILL_DIR, f"dataset-{date_tag}.jsonl")
    written, newest = 0, since
    with open(ds_path, "a", encoding="utf-8") as ds:
        for ts, a in alerts:
            newest = max(newest, ts)  # водяной знак двигаем по кандидату, а не по факту записи
            aid = a.get("alert_id")
            verdict = alert_verdict(cfg, aid)
            if not verdict:
                log(f"  алерт {aid}: нет вердикта в комментариях — пропуск")
                continue
            facts = {
                "title": a.get("alert_title", ""),
                "severity": (a.get("severity") or {}).get("severity_name", ""),
                "source": a.get("alert_source", ""),
                "time": a.get("alert_source_event_time", ""),
                "verdict": verdict,
            }
            # обезличивание ДО json-сериализации: литерал "\n" в JSON
            # ломал lookbehind regex и пропускал имена хостов
            pseudo_facts = {k: pseudonymize(str(v), mapping) for k, v in facts.items()}
            record = {"alert_id": aid, "pseudo_input": pseudo_facts}
            if teacher_on:
                try:
                    prompt = ("Алерт (псевдонимизирован) и черновой вердикт.\n"
                              + json.dumps(pseudo_facts, ensure_ascii=False))
                    record["teacher"] = ask_teacher(cfg, prompt)
                    time.sleep(3)  # бережём free-лимиты
                except Exception as e:
                    log(f"  алерт {aid}: учитель недоступен ({e}) — пропуск оценки")
                    record["teacher"] = None
            ds.write(json.dumps(record, ensure_ascii=False) + "\n")
            written += 1
            newest = max(newest, ts)
            log(f"  алерт {aid}: записан")

    save_mapping(mapping)
    if retro:
        # в датасеты попали только записанные; пропущенные (нет вердикта)
        # дозаписываем в processed.json, иначе ретро-цикл по ним зацикливается
        processed |= {a.get("alert_id") for _, a in alerts}
        save_processed_ids(processed)
    else:
        state["last_ts"] = newest
    with open(STATE_PATH, "w", encoding="utf-8") as f:
        json.dump(state, f)
    log(f"готово: {written} записей → {ds_path} (меток в маппинге: "
        f"{len(mapping['hosts'])} хостов, {len(mapping['ips'])} IP)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
