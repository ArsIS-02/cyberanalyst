#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ночная LoRA-сессия (этап P8, shadow-режим).

Датасет дистилляции (knowledge/distill/dataset-*.jsonl, НЕ публикуется):
  {"alert_id", "pseudo_input": {title, severity, source, time, verdict},
   "teacher": "{score, issues, reference_verdict}"}

Пайплайн сессии:
  1. preflight — платформа arm64, свободное место, наличие mlx-lm (для --train);
  2. сбор пар (ввод -> эталонный вердикт учителя), фильтр по score;
  3. страж утечек: приватные имена хостов/доменов/УЗ не должны попасть
     в обучающие данные (датасет уже псевдонимизирован distill.py — это
     вторая линия защиты);
  4. детерминированный сплит train/eval (по хешу alert_id);
  5. обучение адаптера mlx_lm.lora (Qwen2.5, 4-битная база, LoRA);
  6. shadow-сравнение: базовая модель vs база+адаптер на eval-выборке,
     отчёт в logs/ — БЕЗ каких-либо записей в IRIS и замены боевой модели.

Продакшн не затрагивается: Ollama и его модели не трогаем, адаптер лежит
отдельно (knowledge/distill/lora/adapters/<дата>/). Перевод адаптера в бой —
отдельное ручное решение владельца после просмотра shadow-отчёта.

Использование:
    python3 lora_train.py                # отчёт по датасету (без обучения)
    python3 lora_train.py --train        # полная сессия (обучение + shadow)
    python3 lora_train.py --min-records 20 --train   # понизить порог записей

Ключи config.env (все с разумными значениями по умолчанию):
  LORA_BASE_MODEL   = mlx-community/Qwen2.5-14B-Instruct-4bit
  LORA_NUM_LAYERS   = 16        (сколько последних слоёв тюнить)
  LORA_EPOCHS       = 3
  LORA_BATCH_SIZE   = 1
  LORA_MAX_SEQ      = 1024
  LORA_MIN_RECORDS  = 50        (ниже — только отчёт, без обучения)
  LORA_MIN_SCORE    = 5         (оценка учителя 0-10, ниже — пропуск записи)
  LORA_EVAL_FRAC    = 0.2       (доля eval для shadow-сравнения)
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys

import distill  # load_private_patterns — страж утечек

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DISTILL_DIR = os.path.join(BASE_DIR, "knowledge", "distill")
LORA_DIR = os.path.join(DISTILL_DIR, "lora")
LOGS_DIR = os.path.join(BASE_DIR, "logs")

LORA_SYSTEM_PROMPT = (
    "Ты — автономный SOC-аналитик по имени Кибераналитик. По сводке алерта "
    "SIEM и черновику вердикта подготовь эталонный разбор: краткий протокол "
    "(время, хост, процесс, причина срабатывания), три оценки — угроза, "
    "инцидент, нарушение пользователя — и итоговое действие."
)


def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"{ts} {msg}", flush=True)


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


def cfg_int(cfg, key, default):
    try:
        return int(cfg.get(key, default))
    except (TypeError, ValueError):
        return default


def load_records():
    """Все валидные записи датасетов дистилляции."""
    records = []
    if not os.path.isdir(DISTILL_DIR):
        return records  # датасет живёт только на хосте (в .gitignore)
    for name in sorted(os.listdir(DISTILL_DIR)):
        if not re.fullmatch(r"dataset-\d{4}-\d{2}-\d{2}\.jsonl", name):
            continue
        path = os.path.join(DISTILL_DIR, name)
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(r.get("pseudo_input"), dict):
                continue
            try:
                teacher = json.loads(r["teacher"]) if r.get("teacher") else {}
            except (json.JSONDecodeError, TypeError):
                teacher = {}
            records.append({
                "alert_id": r.get("alert_id"),
                "input": r["pseudo_input"],
                "score": teacher.get("score"),
                "reference": teacher.get("reference_verdict"),
                "source_file": name,
            })
    return records


def build_pairs(records, min_score):
    """Записи -> обучающие пары (messages-формат mlx-lm). Пропускаем
    записи без эталона, с низкой оценкой учителя или без alert_id."""
    pairs, skipped = [], {"no_ref": 0, "low_score": 0, "no_id": 0}
    for r in records:
        if not r["reference"] or not r["alert_id"]:
            skipped["no_ref"] += 1
            continue
        if r["score"] is None or r["score"] < min_score:
            skipped["low_score"] += 1
            continue
        inp = r["input"]
        user = (
            f"АЛЕРТ SIEM\n"
            f"заголовок: {inp.get('title', 'не определено')}\n"
            f"severity: {inp.get('severity', 'не определено')}\n"
            f"источник: {inp.get('source', 'не определено')}\n"
            f"время: {inp.get('time', 'не определено')}\n\n"
            f"ЧЕРНОВИК ВЕРДИКТА БОЕВОЙ МОДЕЛИ:\n{inp.get('verdict', '')}\n\n"
            f"Подготовь эталонный вердикт."
        )
        pairs.append({
            "alert_id": r["alert_id"],
            "messages": [
                {"role": "system", "content": LORA_SYSTEM_PROMPT},
                {"role": "user", "content": user},
                {"role": "assistant", "content": r["reference"]},
            ],
        })
    return pairs, skipped


# Слишком общие значения: встречаются в штатных формулировках учителя
# («Known admin task») и не являются индикатором утечки.
GENERIC_LEAK_VALUES = {"admin", "administrator", "root", "user", "guest", "test"}


def leak_guard(pairs):
    """Вторая линия защиты: реальные имена не должны попасть в обучение.
    Совпадение — по границам слова, чтобы не ловить подстроки
    (user «redos» не матчит хост «redosrp1» и наоборот)."""
    priv_hosts, priv_domains, priv_users = distill.load_private_patterns()
    leaks = []
    for p in pairs:
        text = json.dumps(p["messages"], ensure_ascii=False)
        for group, kind in ((priv_hosts, "host"), (priv_domains, "domain"),
                            (priv_users, "user")):
            for value in group:
                if not value or value.lower() in GENERIC_LEAK_VALUES:
                    continue
                if re.search(rf"(?<![A-Za-z0-9_/@-]){re.escape(value)}"
                             rf"(?![A-Za-z0-9_-])", text, re.IGNORECASE):
                    leaks.append(f"{kind}:{value} (alert {p['alert_id']})")
    return leaks


def split_pairs(pairs, eval_frac):
    """Детерминированный сплит по хешу alert_id — воспроизводимые сессии."""
    def bucket(p):
        h = hashlib.sha256(str(p["alert_id"]).encode()).hexdigest()
        return int(h[:8], 16) / 0xFFFFFFFF

    eval_n = max(2, int(len(pairs) * eval_frac)) if len(pairs) >= 5 else 0
    eval_set = sorted(pairs, key=bucket)[:eval_n]
    eval_ids = {p["alert_id"] for p in eval_set}
    train = [p for p in pairs if p["alert_id"] not in eval_ids]
    return train, eval_set


def write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def preflight(need_mlx):
    """Проверки перед сессией. Возвращает список проблем (пустой — ок)."""
    problems = []
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        problems.append(f"платформа {platform.system()}/{platform.machine()} — нужен macOS arm64")
    if sys.version_info < (3, 9):
        problems.append(f"python {sys.version.split()[0]} — нужен >= 3.9")
    free_gb = shutil.disk_usage(BASE_DIR).free / 2**30
    if free_gb < 20:
        problems.append(f"свободно {free_gb:.0f} ГБ — нужно >= 20 ГБ под модель и адаптер")
    if need_mlx:
        try:
            subprocess.run([mlx_python(), "-c", "import mlx_lm"],
                           check=True, capture_output=True)
        except (ImportError, subprocess.CalledProcessError):
            problems.append(
                "mlx-lm не установлен: /opt/homebrew/bin/python3 -m venv "
                + os.path.join(LORA_DIR, "venv")
                + " && \"" + os.path.join(LORA_DIR, "venv", "bin", "pip")
                + "\" install mlx-lm")
    return problems


def mlx_python():
    """Интерпретатор с mlx-lm: venv сессии, иначе текущий python."""
    venv_py = os.path.join(LORA_DIR, "venv", "bin", "python")
    return venv_py if os.path.exists(venv_py) else sys.executable


def train_adapter(data_dir, adapter_dir, cfg):
    """Обучение LoRA-адаптера через mlx_lm.lora (отдельный процесс).
    mlx-lm ждёт КАТАЛОГ с train.jsonl/valid.jsonl/test.jsonl."""
    train_file = os.path.join(data_dir, "train.jsonl")
    iters = max(20, min(300, len(open(train_file, encoding='utf-8').readlines())
                        * cfg_int(cfg, "LORA_EPOCHS", 3)))
    cmd = [
        mlx_python(), "-m", "mlx_lm", "lora",
        "--model", cfg.get("LORA_BASE_MODEL", "mlx-community/Qwen2.5-14B-Instruct-4bit"),
        "--data", data_dir,
        "--train",
        "--fine-tune-type", "lora",
        "--num-layers", str(cfg_int(cfg, "LORA_NUM_LAYERS", 16)),
        "--batch-size", str(cfg_int(cfg, "LORA_BATCH_SIZE", 1)),
        "--max-seq-length", str(cfg_int(cfg, "LORA_MAX_SEQ", 1024)),
        "--iters", str(iters),
        "--adapter-path", adapter_dir,
        "--seed", "42",
    ]
    log(f"обучение: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    return iters


def generate(python, model, adapter_dir, prompt_file, out_file, max_tokens=600):
    # mlx-lm 0.32: --prompt-file нет — читаем файл сами и передаём строкой
    prompt = open(prompt_file, encoding="utf-8").read()
    cmd = [python, "-m", "mlx_lm", "generate",
           "--model", model,
           "--prompt", prompt,
           "--max-tokens", str(max_tokens),
           "--temp", "0"]
    if adapter_dir:
        cmd += ["--adapter-path", adapter_dir]
    with open(out_file, "w", encoding="utf-8") as f:
        subprocess.run(cmd, stdout=f, check=True)


def shadow_compare(eval_set, adapter_dir, cfg, session_dir):
    """Базовая модель vs база+адаптер на eval-выборке. Только файлы, без IRIS."""
    model = cfg.get("LORA_BASE_MODEL", "mlx-community/Qwen2.5-14B-Instruct-4bit")
    py = mlx_python()
    rows = []
    for p in eval_set:
        prompt = "\n\n".join(f"{m['role']}: {m['content']}" for m in p["messages"][:2])
        pf = os.path.join(session_dir, f"prompt-{p['alert_id']}.txt")
        with open(pf, "w", encoding="utf-8") as f:
            f.write(prompt)
        base_out = os.path.join(session_dir, f"base-{p['alert_id']}.txt")
        lora_out = os.path.join(session_dir, f"lora-{p['alert_id']}.txt")
        generate(py, model, None, pf, base_out)
        generate(py, model, adapter_dir, pf, lora_out)
        rows.append({
            "alert_id": p["alert_id"],
            "reference": p["messages"][2]["content"],
            "base_output": open(base_out, encoding="utf-8").read(),
            "lora_output": open(lora_out, encoding="utf-8").read(),
        })
        log(f"shadow: алерт {p['alert_id']} — база и адаптер ответили")

    def decision_of(text):
        m = re.search(r"(ЗАКРЫТЬ|ЭСКАЛАЦИ[ЯИ]|ИНЦИДЕНТ|УТОЧНЕНИ[ЕЯ])", text)
        return m.group(1)[:6] if m else "нет решения"

    report = {
        "model": model,
        "adapter": adapter_dir,
        "eval_records": len(rows),
        "decisions": {
            "reference": [decision_of(r["reference"]) for r in rows],
            "base": [decision_of(r["base_output"]) for r in rows],
            "lora": [decision_of(r["lora_output"]) for r in rows],
        },
        "exact_match_reference": {
            "base": sum(r["base_output"].strip() == r["reference"].strip() for r in rows),
            "lora": sum(r["lora_output"].strip() == r["reference"].strip() for r in rows),
        },
        "rows": rows,
        "note": "Автоматические метрики — вспомогательные; итоговое решение "
                "о качестве — за человеком после чтения отчёта.",
    }
    report_path = os.path.join(session_dir, "shadow-report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    log(f"shadow-отчёт: {report_path}")
    return report_path


def main():
    ap = argparse.ArgumentParser(description="Ночная LoRA-сессия (shadow-режим)")
    ap.add_argument("--train", action="store_true",
                    help="выполнить обучение (по умолчанию — только отчёт)")
    ap.add_argument("--shadow-only", action="store_true",
                    help="только shadow-сравнение с уже обученным адаптером")
    ap.add_argument("--min-records", type=int, default=None,
                    help="переопределить LORA_MIN_RECORDS")
    args = ap.parse_args()

    cfg = load_config()
    min_records = args.min_records or cfg_int(cfg, "LORA_MIN_RECORDS", 50)
    min_score = cfg_int(cfg, "LORA_MIN_SCORE", 5)
    eval_frac = float(cfg.get("LORA_EVAL_FRAC", "0.2"))

    problems = preflight(need_mlx=args.train)
    if problems:
        for p in problems:
            log(f"PREFLIGHT FAIL: {p}")
        sys.exit(2)

    records = load_records()
    pairs, skipped = build_pairs(records, min_score)
    log(f"записей в датасетах: {len(records)}; пар после фильтров: {len(pairs)} "
        f"(пропущено: {skipped})")

    if len(pairs) < min_records:
        log(f"пар {len(pairs)} < порога {min_records} — обучение отложено, "
            f"датасет продолжает накапливаться")
        if not args.train:
            return
        sys.exit(0)

    leaks = leak_guard(pairs)
    if leaks:
        for l in leaks[:10]:
            log(f"LEAK GUARD: {l}")
        log("утечка приватных данных — сессия прервана")
        sys.exit(3)

    train, eval_set = split_pairs(pairs, eval_frac)
    log(f"сплит: train {len(train)}, eval {len(eval_set)}")

    session_tag = datetime.date.today().isoformat()
    session_dir = os.path.join(LORA_DIR, session_tag)

    if args.shadow_only:
        adapter_dir = os.path.join(session_dir, "adapter")
        if not os.path.isdir(adapter_dir):
            log(f"адаптер не найден: {adapter_dir}")
            sys.exit(5)
        leaks = leak_guard(pairs)
        if leaks:
            log("утечка приватных данных — сессия прервана")
            sys.exit(3)
        _train, eval_set = split_pairs(pairs, eval_frac)
        log(f"shadow-only: eval {len(eval_set)} записей")
        if eval_set:
            shadow_compare(eval_set, adapter_dir, cfg, session_dir)
        return

    os.makedirs(session_dir, mode=0o700, exist_ok=True)
    write_jsonl(os.path.join(session_dir, "train.jsonl"),
                [{"messages": p["messages"]} for p in train])
    write_jsonl(os.path.join(session_dir, "valid.jsonl"),
                [{"messages": p["messages"]} for p in eval_set])
    log(f"обучающая выборка: {session_dir}/train.jsonl")

    if not args.train:
        log("отчёт готов (без --train обучение не запускается)")
        return

    adapter_dir = os.path.join(session_dir, "adapter")
    try:
        iters = train_adapter(session_dir, adapter_dir, cfg)
        log(f"обучение завершено за {iters} итераций: {adapter_dir}")
    except subprocess.CalledProcessError as e:
        log(f"обучение прервано с кодом {e.returncode} — прод не затронут")
        sys.exit(4)

    if eval_set:
        shadow_compare(eval_set, adapter_dir, cfg, session_dir)
    log("сессия завершена: адаптер НЕ подключён к проду, перевод в бой — "
        "отдельное ручное решение владельца")


if __name__ == "__main__":
    main()
