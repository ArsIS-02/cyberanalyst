#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Панель управления исключениями детектов Graylog.

Каждый детект (event definition) можно скорректировать на факторы, которые
не должны приводить к срабатыванию: панель добавляет в запрос детекта
суффикс «AND NOT (field:"pattern" OR ...)» через Graylog API и хранит
применённый суффикс локально (идемпотентное переприменение и откат).
"""
import base64
import datetime
import html
import json
import os
import re
import urllib.parse
import urllib.request

from flask import Flask, abort, redirect, render_template_string, request

BASE = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(BASE, "exclusions.env")
STORE_FILE = os.path.join(BASE, "knowledge", "exclusions.json")

app = Flask(__name__)


def load_env():
    cfg = {}
    with open(ENV_FILE) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg


CFG = load_env()


def gl_request(method, path, body=None):
    auth = base64.b64encode(
        (CFG["GL_TOKEN"] + ":token").encode()).decode()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        CFG["GL_URL"].rstrip("/") + path, data=data, method=method,
        headers={"Authorization": "Basic " + auth,
                 "X-Requested-By": "exclusions-panel",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode() or "{}"
    return json.loads(raw)


def load_store():
    if os.path.exists(STORE_FILE):
        with open(STORE_FILE) as f:
            return json.load(f)
    return {}


def save_store(store):
    tmp = STORE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(store, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STORE_FILE)


FACTOR_RE = re.compile(r"^[A-Za-z0-9_.\-]+:.+$")


def parse_factors(text):
    """Текст из textarea (по одному фактору на строку) -> список dict."""
    factors = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if not FACTOR_RE.match(line):
            raise ValueError(f"некорректный фактор: {line!r} (нужно поле:шаблон)")
        field, pattern = line.split(":", 1)
        pattern = pattern.strip().strip('"')
        if not pattern:
            raise ValueError(f"пустой шаблон в факторе: {line!r}")
        factors.append({"field": field.strip(), "pattern": pattern})
    return factors


def build_suffix(factors):
    parts = []
    for f in factors:
        pattern = f["pattern"].replace("\\", "\\\\").replace('"', '\\"')
        parts.append(f'{f["field"]}:"{pattern}"')
    return " AND NOT (" + " OR ".join(parts) + ")"


def get_definition(def_id):
    return gl_request("GET", f"/api/events/definitions/{def_id}")


def put_query(definition, new_query):
    dto = {
        "id": definition["id"],
        "title": definition["title"],
        "description": definition.get("description") or "",
        "priority": definition.get("priority", 2),
        "config": definition["config"],
        "field_spec": definition.get("field_spec") or {},
        "key_spec": definition.get("key_spec") or [],
        "notification_settings": definition.get("notification_settings") or {},
        "notifications": definition.get("notifications") or [],
        "storage": definition.get("storage") or [],
        "alert": definition.get("alert", False),
    }
    dto["config"]["query"] = new_query
    gl_request("PUT", f"/api/events/definitions/{definition['id']}", dto)


PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Исключения детектов — SOC</title>
<style>
body{margin:0;background:#11111b;color:#cdd6f4;font-family:Arial,Helvetica,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:20px}
h1{font-size:20px;margin:0 0 4px}
.sub{color:#a6adc8;font-size:13px;margin:0 0 18px}
.msg{background:#313244;border-radius:8px;padding:10px 14px;margin:0 0 16px;font-size:14px}
.msg.err{border:1px solid #f38ba8;color:#f38ba8}
.det{background:#1e1e2e;border-radius:8px;margin:0 0 14px;overflow:hidden}
.det-head{background:#313244;padding:10px 16px;font-weight:bold;font-size:14px}
.det-head .qcur{color:#a6e3a1;font-weight:normal;font-size:12px}
.det-body{padding:14px 16px}
pre{background:#181825;border-radius:6px;padding:10px 12px;font-size:12px;white-space:pre-wrap;word-break:break-all;color:#f9e2af}
pre .exc{color:#a6e3a1}
textarea{width:100%;box-sizing:border-box;background:#181825;color:#cdd6f4;border:1px solid #45475a;border-radius:6px;padding:8px 10px;font-family:Menlo,Consolas,monospace;font-size:12px;height:64px}
button{background:#89b4fa;color:#11111b;border:0;border-radius:6px;padding:8px 16px;font-weight:bold;font-size:13px;cursor:pointer}
button.clear{background:#45475a;color:#cdd6f4}
button:hover{filter:brightness(1.1)}
.row{margin-top:10px;display:flex;gap:10px;align-items:center}
.hint{color:#6c7086;font-size:11px}
input[type=search]{background:#181825;color:#cdd6f4;border:1px solid #45475a;border-radius:6px;padding:8px 12px;width:320px;font-size:14px}
a{color:#89b4fa}
</style></head><body><div class="wrap">
<h1>🛡️ Исключения детектов Graylog</h1>
<p class="sub">Факторы, которые не должны приводить к срабатыванию. Формат: <code>поле:шаблон</code>, по одному на строку (напр. <code>proctitle:"smk-t*"</code>). Суффикс <span style="color:#a6e3a1">AND NOT (...)</span> добавляется в запрос детекта.</p>
<form method="get"><input type="search" name="q" value="{{ q }}" placeholder="фильтр по названию…"> <button type="submit">Найти</button> <span class="hint">детектов: {{ total }}</span></form>
<p></p>
{% if ok %}<div class="msg">✅ Сохранено: {{ ok }}</div>{% endif %}
{% if err %}<div class="msg err">❌ {{ err }}</div>{% endif %}
{% for d in defs %}
<div class="det">
  <div class="det-head">{{ d.title }} <span class="qcur">{{ d.state }}</span></div>
  <div class="det-body">
    <pre>{{ d.query_base }}<span class="exc">{{ d.query_exc }}</span></pre>
    <form method="post" action="/exclusions/{{ d.id }}">
      <textarea name="factors" placeholder="поле:шаблон — по одному на строку">{% for f in d.factors %}{{ f.field }}:{{ f.pattern }}
{% endfor %}</textarea>
      <div class="row">
        <button type="submit" name="action" value="save">Сохранить исключения</button>
        {% if d.has_exc %}<button type="submit" class="clear" name="action" value="clear">Убрать исключения</button>{% endif %}
        <span class="hint">{% if d.updated %}обновлено: {{ d.updated }}{% endif %}</span>
      </div>
    </form>
  </div>
</div>
{% endfor %}
</div></body></html>"""


def split_query(query, suffix):
    if suffix and query.endswith(suffix):
        return query[:-len(suffix)], suffix
    return query, ""


@app.route("/")
def index():
    q = (request.args.get("q") or "").strip().lower()
    store = load_store()
    items = []
    page = 1
    while page <= 10:
        batch = gl_request(
            "GET", f"/api/events/definitions?per_page=200&page={page}")
        part = batch.get("event_definitions") or []
        items.extend(part)
        if len(items) >= (batch.get("total") or 0) or not part:
            break
        page += 1
    rows = []
    for e in items:
        title = e.get("title") or ""
        if q and q not in title.lower():
            continue
        cfg = e.get("config") or {}
        query = cfg.get("query") or ""
        st = store.get(e["id"]) or {}
        suffix = st.get("applied_suffix") or ""
        base, exc = split_query(query, suffix)
        rows.append({
            "id": e["id"], "title": title, "state": e.get("state") or "",
            "query_base": base, "query_exc": exc,
            "factors": st.get("factors") or [],
            "has_exc": bool(st.get("factors")),
            "updated": st.get("updated") or "",
        })
    return render_template_string(
        PAGE, defs=rows, q=request.args.get("q") or "", total=len(items),
        ok=request.args.get("ok") or "", err=request.args.get("err") or "")


@app.route("/exclusions/<def_id>", methods=["POST"])
def save(def_id):
    action = request.form.get("action")
    store = load_store()
    try:
        definition = get_definition(def_id)
        old = store.get(def_id) or {}
        query = (definition.get("config") or {}).get("query") or ""
        old_suffix = old.get("applied_suffix") or ""
        if old_suffix and query.endswith(old_suffix):
            query = query[:-len(old_suffix)]
        if action == "clear":
            put_query(definition, query)
            store.pop(def_id, None)
            save_store(store)
            return redirect("/?ok=" + urllib.parse.quote(
                f"{definition.get('title') or def_id}: исключения убраны"))
        factors = parse_factors(request.form.get("factors"))
        if not factors:
            raise ValueError("не указано ни одного фактора")
        suffix = build_suffix(factors)
        put_query(definition, query + suffix)
        store[def_id] = {
            "title": definition.get("title") or "",
            "factors": factors,
            "applied_suffix": suffix,
            "updated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        save_store(store)
        return redirect("/?ok=" + urllib.parse.quote(
            f"{definition.get('title') or def_id}: исключения применены"))
    except Exception as e:
        return redirect("/?err=" + urllib.parse.quote(str(e)))


@app.route("/healthz")
def healthz():
    return "ok"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8791)
