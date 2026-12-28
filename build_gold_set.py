#!/usr/bin/env python3
"""Read-only выгрузка закрытых алертов в обезличенный gold-set.

Человеческие вердикты и постоянные whitelist-правила являются метками; гипотезы
локальной модели ground truth не образуют. Внешние LLM API не вызываются.
"""
from __future__ import annotations

import collections
import datetime as dt
import hashlib
import json
import os
import re
import ssl
from pathlib import Path

# Локальная лаборатория использует внутренний CA, недоступный управляемому
# Python. Ослабление TLS только для read-only выгрузки и только по явному флагу.
if os.environ.get("LAB_INSECURE_TLS") == "1":
    ssl._create_default_https_context = ssl._create_unverified_context

import distill
import triage
from audit import redact
from security import detect_injection

BASE = Path(__file__).resolve().parent
OUT = BASE / "replay" / "gold-set.jsonl"
MAPPING = BASE / "reference" / "gold-mapping.json"
SUMMARY = BASE / "replay" / "gold-summary.json"


def comments(alert_id):
    data = triage.iris_get(f"/api/v2/alerts/{alert_id}/comments")
    items = data.get("data", data) if isinstance(data, dict) else data
    return sorted(items or [], key=lambda c: c.get("comment_id", 0))


def is_cyber(comment):
    login = (comment.get("user") or {}).get("user_login", "")
    text = str(comment.get("comment_text") or "")
    return login == triage.CYBER_LOGIN or text.startswith(triage.DRAFT_MARK)


def classify(alert, rules):
    items = [c for c in comments(alert["alert_id"])
             if not str(c.get("comment_text") or "").startswith(triage.AUTOREPEAT_PREFIX)]
    humans = [c for c in items if not is_cyber(c)]
    last_human = humans[-1] if humans else None
    last_human_text = str(last_human.get("comment_text") or "") if last_human else ""
    human_reply = None
    if items and not is_cyber(items[-1]):
        human_reply = str(items[-1].get("comment_text") or "")
    code_reason = triage.match_close_reason(triage.fix_layout(last_human_text)) if last_human else None
    threat = bool(re.search(r"угроза\s*:\s*да|подтвержда\w*\s+угроз|реальна\w+\s+угроз|инцидент\s*:\s*регистрируется",
                            last_human_text, re.I))
    benign_human = bool(re.search(r"угроза\s*:\s*нет|не\s+угроза|ложн\w*\s+сработ", last_human_text, re.I))
    rule = triage.match_autoclose_rule(alert, rules)
    if threat:
        return {"expected": "эскалация", "threat": True, "label_source": "human_threat_verdict",
                "scored": True, "human_reply": human_reply, "reference_verdict": last_human_text,
                "baseline_rule_hit": rule}
    if code_reason or benign_human:
        return {"expected": "закрыт", "threat": False, "label_source": "human_close_verdict",
                "scored": True, "human_reply": human_reply, "reference_verdict": last_human_text,
                "baseline_rule_hit": rule}
    if rule:
        return {"expected": "закрыт", "threat": False, "label_source": "persistent_human_whitelist",
                "scored": True, "human_reply": human_reply, "reference_verdict": last_human_text,
                "baseline_rule_hit": rule}
    return None


def trimmed_alert(alert):
    keep = {k: alert.get(k) for k in (
        "alert_id", "alert_title", "alert_severity_id", "alert_status_id",
        "alert_creation_time", "alert_source", "alert_source_ref",
        "alert_source_event_time", "alert_note")}
    source = alert.get("alert_source_content")
    if isinstance(source, str):
        try:
            source = json.loads(source)
        except Exception:
            pass
    if source:
        keep["alert_source_content"] = source
    return redact(keep)


def pseudonymize_text(text, mapping):
    result = distill.pseudonymize(str(text), mapping)
    # Имя в домашнем каталоге остаётся идентификатором даже без отдельного поля
    # username. Обрабатываем его после основного mapping, чтобы совпадения с
    # явными УЗ получали тот же псевдоним (например, USER-5).
    home_re = re.compile(r"/(?:Users|home)/([^/\s\"'\\]+)")
    def replace_home_user(match):
        value = match.group(1)
        if value == "Shared" or re.fullmatch(r"USER-\d+", value):
            return match.group(0)
        if value not in mapping["users"]:
            mapping["users"][value] = f"USER-{len(mapping['users']) + 1}"
        return match.group(0).replace(value, mapping["users"][value], 1)
    result = home_re.sub(replace_home_user, result)
    # Дополнительный барьер для доменов, которых не было в приватном списке.
    domain_re = re.compile(r"(?<![\w@/-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?", re.I)
    def replace_domain(match):
        value = match.group(0)
        if value.startswith(("HOST-", "DOMAIN-")):
            return value
        if value not in mapping["domains"]:
            mapping["domains"][value] = f"DOMAIN-{len(mapping['domains']) + 1}"
        return mapping["domains"][value]
    return domain_re.sub(replace_domain, result)


def pseudo(value, mapping):
    return json.loads(pseudonymize_text(json.dumps(value, ensure_ascii=False, default=str), mapping))


def select_scored(candidates, target=36):
    """Разнообразие по детектам; подтверждённые угрозы имеют приоритет."""
    candidates.sort(key=lambda x: (
        not x[1]["threat"], x[1]["label_source"] != "human_close_verdict",
        -x[0].get("alert_id", 0)))
    selected = []
    counts = collections.Counter()
    for cap in (3, 5, target):
        for alert, label in candidates:
            aid = alert["alert_id"]
            if aid in {a["alert_id"] for a, _ in selected}:
                continue
            title = alert.get("alert_title", "")
            if counts[title] >= cap:
                continue
            selected.append((alert, label))
            counts[title] += 1
            if len(selected) >= target:
                return selected
    return selected


def privacy_scan(path):
    text = path.read_text(encoding="utf-8")
    leaks = []
    for host in distill.candidate_hosts():
        if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(host)}(?![A-Za-z0-9_-])", text, re.I):
            leaks.append(f"host:{hashlib.sha256(host.encode()).hexdigest()[:10]}")
    hosts, domains, users = distill.load_private_patterns()
    for value in domains:
        if value and value.lower() in text.lower():
            leaks.append(f"domain:{hashlib.sha256(value.encode()).hexdigest()[:10]}")
    # Общие имена схем (user/administrator) не являются идентификаторами
    # конкретного человека. Персональные УЗ проверяем с границами токена.
    generic_accounts = {"user", "admin", "administrator", "root", "cyberanalyst"}
    for value in users - generic_accounts:
        if re.search(rf"(?<![\w/@-]){re.escape(value)}(?![\w-])", text, re.I):
            leaks.append(f"user:{hashlib.sha256(value.encode()).hexdigest()[:10]}")
    if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        leaks.append("ipv4:unclassified")
    if re.search(r"/(?:Users|home)/(?!USER-\d+(?![\w-])|Shared(?![\w-]))[^/\s\"'\\]+", text):
        leaks.append("home_path:unclassified")
    if re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text):
        leaks.append("email:unclassified")
    return sorted(set(leaks))


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    mapping = {"hosts": {}, "ips": {}, "users": {}, "domains": {}}
    rules = triage.load_autoclose_rules()
    since = int((dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).timestamp())
    raw_alerts = distill.closed_alerts_since(triage.CFG, since, 160)
    print(f"Получено закрытых алертов read-only: {len(raw_alerts)}", flush=True)
    candidates = []
    for _, alert in raw_alerts:
        try:
            label = classify(alert, rules)
        except Exception as exc:
            print(f"Алерт {alert.get('alert_id')}: комментарии пропущены ({type(exc).__name__})", flush=True)
            continue
        if label and label["scored"]:
            candidates.append((alert, label))
    selected = select_scored(candidates, 36)
    print(f"Отобрано scored-алертов: {len(selected)} из {len(candidates)}", flush=True)
    records = []
    for index, (alert, label) in enumerate(selected, 1):
        aid = alert["alert_id"]
        try:
            storm = triage.storm_analysis(alert)
        except Exception as exc:
            storm = f"ВЫБОРКА ЛОГОВ ШТОРМА: ошибка ({type(exc).__name__})"
        clean_alert = pseudo(trimmed_alert(alert), mapping)
        clean_label = {
            key: pseudonymize_text(value, mapping) if isinstance(value, str) else value
            for key, value in label.items()
        }
        record = {
            "gold_id": f"GOLD-{index:03d}",
            "source_alert_id": aid,
            "alert": clean_alert,
            "expected": label["expected"],
            "threat": label["threat"],
            "scored": True,
            "label_source": label["label_source"],
            "human_reply": clean_label["human_reply"],
            "reference_verdict": clean_label["reference_verdict"][:4000],
            "baseline_rule_hit": clean_label["baseline_rule_hit"],
            "baseline_ioc": bool(triage.ioc_in_alert(alert)),
            "storm_evidence": pseudonymize_text(storm, mapping)[:10000] if storm else "",
            "injection_flags": list(detect_injection(json.dumps(clean_alert, ensure_ascii=False))),
        }
        records.append(record)
        print(f"Подготовлен {record['gold_id']} (метка: {label['label_source']})", flush=True)
    with OUT.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    MAPPING.parent.mkdir(parents=True, exist_ok=True)
    with MAPPING.open("w", encoding="utf-8") as handle:
        json.dump(mapping, handle, ensure_ascii=False, indent=2, sort_keys=True)
    os.chmod(MAPPING, 0o600)
    leaks = privacy_scan(OUT)
    summary = {
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "records": len(records),
        "scored": sum(bool(r["scored"]) for r in records),
        "threat_labels": sum(bool(r["threat"]) for r in records),
        "label_sources": dict(collections.Counter(r["label_source"] for r in records)),
        "unique_titles": len({r["alert"].get("alert_title") for r in records}),
        "injection_flagged": sum(bool(r["injection_flags"]) for r in records),
        "privacy_scan_findings": leaks,
        "external_teacher_called": False,
        "iris_writes": 0,
    }
    SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    if len(records) < 30 or leaks:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
