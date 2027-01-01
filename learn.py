#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""learn.py — самообучение триаж-агента: запись новых знаний в базу.

Режимы:
    learn.py file <путь.md> [тема]           — добавить markdown-файл в knowledge/learnings/
    learn.py note "<тема>" "<текст>"         — добавить заметку напрямую
    learn.py verdict <alert_id> "<текст>"    — подтверждённый вердикт -> history + patterns
    learn.py sync                            — выгрузить базу знаний в Open Notebook (RAG)
    learn.py suggest [--dry-run]             — локальная модель → предложения в карантин
    learn.py propose <путь.json> [--dry-run] — проверить/сохранить JSON-предложения
    learn.py pending                         — показать предложения, ожидающие разбора

База знаний — обычные markdown-файлы в ./knowledge/. Триаж читает
hosts.md, verdict_template.md, patterns.md и последние файлы history/.
Файлы из learnings/ подхватываются при sync (и читаются триажем, если
подключить их в load_knowledge — см. triage.py).
"""
import datetime
import json
import os
import re
import sys
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KNOWLEDGE_DIR = os.path.join(BASE_DIR, "knowledge")
LEARNINGS_DIR = os.path.join(KNOWLEDGE_DIR, "learnings")
HISTORY_DIR = os.path.join(KNOWLEDGE_DIR, "history")

NOTEBOOK_API = "http://localhost:5055/api"
NOTEBOOK_NAME = "SOC Triage — база знаний"


def slug(text, n=40):
    s = re.sub(r"[^0-9A-Za-zА-Яа-я]+", "-", text).strip("-").lower()
    return s[:n] or "note"


def store(topic, text):
    os.makedirs(LEARNINGS_DIR, exist_ok=True)
    today = datetime.date.today().isoformat()
    path = os.path.join(LEARNINGS_DIR, f"{today}-{slug(topic)}.md")
    with open(path, "a") as f:
        f.write(f"\n\n## {topic}\n\n")
        f.write(f"_добавлено {datetime.datetime.now().isoformat(timespec='seconds')}_\n\n")
        f.write(text.strip() + "\n")
    print("saved:", path)
    return path


def store_verdict(alert_id, text):
    """Подтверждённый человеком вердикт — эталонный пример для модели."""
    os.makedirs(HISTORY_DIR, exist_ok=True)
    today = datetime.date.today().isoformat()
    path = os.path.join(HISTORY_DIR, f"{today}.md")
    with open(path, "a") as f:
        f.write(f"\n\n## ПОДТВЕРЖДЁННЫЙ вердикт | алерт {alert_id}\n\n")
        f.write(f"_подтверждён аналитиком {datetime.datetime.now().isoformat(timespec='seconds')}_\n\n")
        f.write(text.strip() + "\n")
    print("verdict saved:", path)


def _multipart(fields):
    """Простейший multipart/form-data для текстовых полей."""
    boundary = "----triageagent7f3a1c9b"
    body = b""
    for k, v in fields.items():
        body += (f"--{boundary}\r\n"
                 f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                 f"{v}\r\n").encode()
    body += f"--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"


def nb_request(method, path, payload=None, password=None, form=None):
    url = NOTEBOOK_API + path
    data = None
    req = urllib.request.Request(url, method=method)
    if form is not None:
        data, ctype = _multipart(form)
        req.add_header("Content-Type", ctype)
    elif payload is not None:
        data = json.dumps(payload).encode()
        req.add_header("Content-Type", "application/json")
    req.data = data
    if password:
        req.add_header("Authorization", "Bearer " + password)
    return json.load(urllib.request.urlopen(req, timeout=120))


def collect_knowledge():
    docs = []
    for root, _dirs, files in os.walk(KNOWLEDGE_DIR):
        # history/ — сырые логи обработки, для RAG не нужны (объёмно и шумно)
        if os.path.basename(root) == "history":
            continue
        for fn in sorted(files):
            if fn.endswith(".md"):
                p = os.path.join(root, fn)
                with open(p) as f:
                    docs.append((os.path.relpath(p, KNOWLEDGE_DIR), f.read()))
    return docs


def sync_notebook():
    """Выгрузка базы знаний в Open Notebook как источники одного блокнота."""
    password = None
    env_path = "/Volumes/PodmanData/open-notebook/.env"
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                if line.startswith("OPEN_NOTEBOOK_PASSWORD="):
                    password = line.split("=", 1)[1].strip()
    try:
        nb_request("GET", "/notebooks", password=password)
    except Exception as e:
        print("Open Notebook недоступен, синк пропущен:", e)
        return
    docs = collect_knowledge()
    print(f"knowledge docs: {len(docs)}")
    # API Open Notebook: создаём/ищем блокнот и заливаем каждый документ источником.
    # Формат эндпоинтов может отличаться между версиями — ошибки логируем, не падаем.
    try:
        notebooks = nb_request("GET", "/notebooks", password=password)
        nb_id = None
        items = notebooks if isinstance(notebooks, list) else notebooks.get("data", [])
        for nb in items:
            if nb.get("name") == NOTEBOOK_NAME:
                nb_id = nb.get("id")
                break
        if not nb_id:
            nb = nb_request("POST", "/notebooks",
                            {"name": NOTEBOOK_NAME,
                             "description": "База знаний локального триаж-агента (автосинк)"},
                            password=password)
            nb_id = nb.get("id")
        print("notebook id:", nb_id)
        for rel, text in docs:
            # embed=true блокирует запрос на время эмбеддинга и таймаутит —
            # заливаем без эмбеддинга, векторизацию Open Notebook сделает сам
            try:
                nb_request("POST", "/sources", password=password, form={
                    "type": "text",
                    "notebook_id": nb_id,
                    "title": rel,
                    "content": text[:20000],
                    "embed": "false",
                })
                print("  synced:", rel)
            except Exception as e:
                print("  FAIL:", rel, e)
    except Exception as e:
        print("sync error:", e)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    mode = sys.argv[1]
    if mode == "file":
        with open(sys.argv[2]) as f:
            text = f.read()
        topic = sys.argv[3] if len(sys.argv) > 3 else os.path.basename(sys.argv[2])
        store(topic, text)
    elif mode == "note":
        store(sys.argv[2], sys.argv[3])
    elif mode == "verdict":
        store_verdict(sys.argv[2], sys.argv[3])
    elif mode == "sync":
        sync_notebook()
    elif mode in ("suggest", "propose", "pending"):
        from knowledge_pending import PendingStore
        from pattern_suggestions import parse_proposals, store_proposals, suggest
        pending = PendingStore(KNOWLEDGE_DIR)
        dry_run = "--dry-run" in sys.argv[2:]
        if mode == "suggest":
            try:
                suggest(pending, dry_run=dry_run)
            except Exception as e:
                # Шаг не должен ронять весь конвейер: модель иногда
                # возвращает не-JSON — логируем и продолжаем без предложений.
                print(f"suggest: пропуск шага ({type(e).__name__}: {e})")
        elif mode == "propose":
            if len(sys.argv) < 3 or sys.argv[2].startswith("--"):
                raise SystemExit("укажите путь к JSON-массиву предложений")
            with open(sys.argv[2], encoding="utf-8") as f:
                candidates = parse_proposals(f.read())
            items = store_proposals(candidates, pending, source="json_import", dry_run=dry_run)
            print(f"предложений: {len(items)}; режим: {'dry-run' if dry_run else 'pending'}")
            for item in items:
                print(f"  {item['proposal_id']} {item['name']} [{item['status']}]")
        else:
            items = pending.list_pending()
            print(json.dumps(items, ensure_ascii=False, indent=2))
            print(f"всего ожидает ручного разбора: {len(items)}")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
