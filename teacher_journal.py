#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""teacher_journal.py — протокол сессий обучения Кибераналитика у Учителя.

Учитель (бэкенд gigachat/openai, см. distill.py) оценивает разборы агента
по шкале 0–10 и даёт эталонный вердикт; результаты копятся в
knowledge/distill/dataset-*.jsonl. Этот скрипт превращает датасет сессии в
читаемый протокол knowledge/learnings/<дата>-teacher-session.md: статистика
оценок, тренд к прошлой сессии, уроки (низкие оценки) и эталонные разборы
(высокие). Канонические правила, выведенные из протоколов, живут в
knowledge/teacher_lessons.md.

Режимы:
    teacher_journal.py write [dataset.jsonl]  — записать/переписать протокол сессии
    teacher_journal.py status                 — сводка по всем сессиям (тренд)
"""
import configparser
import datetime
import json
import os
import re
import statistics
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KNOWLEDGE_DIR = os.path.join(BASE_DIR, "knowledge")
DISTILL_DIR = os.path.join(KNOWLEDGE_DIR, "distill")
LEARNINGS_DIR = os.path.join(KNOWLEDGE_DIR, "learnings")

SESSION_RE = re.compile(r"^dataset-(\d{4}-\d{2}-\d{2})\.jsonl$")
JOURNAL_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-teacher-session\.md$")
META_RE = re.compile(r"<!-- teacher-session: date=(\S+) records=(\d+) avg=([\d.]+) -->")
LOW_SCORE = 5   # уроки: score <= LOW_SCORE
HIGH_SCORE = 8  # эталонные разборы: score >= HIGH_SCORE


def read_teacher_backend(config_path=None):
    """Имя бэкенда учителя из config.env (DISTILL_TEACHER_BACKEND)."""
    config_path = config_path or os.path.join(BASE_DIR, "config.env")
    backend = None
    if os.path.exists(config_path):
        with open(config_path) as f:
            for line in f:
                m = re.match(r"\s*DISTILL_TEACHER_BACKEND\s*=\s*(\S+)", line)
                if m and not line.strip().startswith("#"):
                    backend = m.group(1)
    return backend or "openai (по умолчанию distill.py)"


def latest_dataset(distill_dir):
    """Свежий dataset-*.jsonl по дате в имени файла."""
    best = None
    for name in os.listdir(distill_dir):
        m = SESSION_RE.match(name)
        if m and os.path.getsize(os.path.join(distill_dir, name)) > 0:
            if best is None or m.group(1) > best[0]:
                best = (m.group(1), name)
    if best is None:
        raise RuntimeError(f"в {distill_dir} нет dataset-*.jsonl")
    return best[1]


def _loads_teacher(text):
    """Ответ учителя как JSON; учитель иногда отдаёт сырые обратные слеши
    (например '.\\account') без экранирования — пробуем починить, иначе None."""
    try:
        return json.loads(text or "{}")
    except json.JSONDecodeError:
        pass
    try:
        return json.loads(re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', text))
    except json.JSONDecodeError:
        return None


def parse_dataset(path):
    """Список разборов: alert_id, title, score, issues, reference_verdict."""
    records = []
    skipped = 0
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            teacher = _loads_teacher(rec.get("teacher"))
            if teacher is None:
                skipped += 1
                continue
            records.append({
                "alert_id": rec.get("alert_id"),
                "title": (rec.get("pseudo_input") or {}).get("title", "")
                .replace("|", "/")[:80],
                "score": teacher.get("score"),
                "issues": (teacher.get("issues") or "").strip(),
                "reference": (teacher.get("reference_verdict") or "").strip(),
            })
    if skipped:
        print(f"пропущено записей с непарсящимся ответом учителя: {skipped}")
    return records


def previous_session(learnings_dir, before_date):
    """(дата, records, avg) прошлой сессии строго раньше before_date."""
    best = None
    for name in os.listdir(learnings_dir):
        m = JOURNAL_RE.match(name)
        if not m or m.group(1) >= before_date:
            continue
        with open(os.path.join(learnings_dir, name), errors="replace") as f:
            meta = META_RE.search(f.read(2000))
        if meta and (best is None or meta.group(1) > best[0]):
            best = (meta.group(1), int(meta.group(2)), float(meta.group(3)))
    return best


def render_session(date, dataset_name, backend, records,
                   learnings_dir=LEARNINGS_DIR):
    scores = [r["score"] for r in records if isinstance(r["score"], (int, float))]
    lines = [
        f"# Сессия обучения у Учителя — {date}",
        "",
        f"<!-- teacher-session: date={date} records={len(records)} "
        f"avg={statistics.mean(scores):.2f} -->",
        f"- Датасет: `knowledge/distill/{dataset_name}`",
        f"- Учитель: {backend}",
        f"- Вердиктов оценено: {len(records)}; средний score "
        f"**{statistics.mean(scores):.2f}** (медиана {statistics.median(scores):.0f}, "
        f"min {min(scores)}, max {max(scores)})",
        f"- Распределение: 0–{LOW_SCORE}: "
        f"{sum(1 for s in scores if s <= LOW_SCORE)}, "
        f"{LOW_SCORE + 1}–{HIGH_SCORE - 1}: "
        f"{sum(1 for s in scores if LOW_SCORE < s < HIGH_SCORE)}, "
        f"{HIGH_SCORE}–10: {sum(1 for s in scores if s >= HIGH_SCORE)}",
    ]
    prev = previous_session(learnings_dir, date)
    if prev:
        diff = statistics.mean(scores) - prev[2]
        arrow = "↑" if diff > 0.05 else "↓" if diff < -0.05 else "="
        lines.append(f"- Тренд к прошлой сессии ({prev[0]}, avg {prev[2]:.2f}): "
                     f"{arrow} {diff:+.2f}")
    lines += ["", "## Уроки (score ≤ %d)" % LOW_SCORE, ""]
    lessons = [r for r in records
               if isinstance(r["score"], (int, float)) and r["score"] <= LOW_SCORE]
    if not lessons:
        lines.append("Низких оценок нет.")
    for r in sorted(lessons, key=lambda x: x["score"]):
        lines += [f"### алерт {r['alert_id']} — {r['title']} (score {r['score']})",
                  "", r["issues"] or "(замечаний нет)", ""]
        if r["reference"]:
            lines += ["Эталон:", "", r["reference"], ""]
    lines += [f"## Эталонные разборы (score ≥ {HIGH_SCORE})", ""]
    best = [r for r in records
            if isinstance(r["score"], (int, float)) and r["score"] >= HIGH_SCORE]
    if not best:
        lines.append("Высоких оценок нет.")
    for r in sorted(best, key=lambda x: -x["score"]):
        lines += [f"### алерт {r['alert_id']} — {r['title']} (score {r['score']})",
                  "", r["issues"] or "(замечаний нет)", ""]
    lines += ["", "## Правила, обновлённые по итогам сессии", "",
              "(заполняет администратор; каноника — `knowledge/teacher_lessons.md`)", ""]
    return "\n".join(lines)


def write_session(distill_dir=DISTILL_DIR, learnings_dir=LEARNINGS_DIR,
                  dataset=None):
    dataset = dataset or latest_dataset(distill_dir)
    m = SESSION_RE.match(os.path.basename(dataset))
    date = m.group(1)
    records = parse_dataset(os.path.join(distill_dir, dataset))
    if not records:
        raise RuntimeError(f"датасет {dataset} пуст")
    backend = read_teacher_backend()
    text = render_session(date, os.path.basename(dataset), backend, records,
                          learnings_dir=learnings_dir)
    os.makedirs(learnings_dir, exist_ok=True)
    out = os.path.join(learnings_dir, f"{date}-teacher-session.md")
    with open(out, "w") as f:
        f.write(text)
    scores = [r["score"] for r in records if isinstance(r["score"], (int, float))]
    return out, {"date": date, "records": len(records),
                 "avg": statistics.mean(scores)}


def status(learnings_dir=LEARNINGS_DIR):
    sessions = []
    for name in sorted(os.listdir(learnings_dir)):
        m = JOURNAL_RE.match(name)
        if not m:
            continue
        with open(os.path.join(learnings_dir, name), errors="replace") as f:
            meta = META_RE.search(f.read(2000))
        if meta:
            sessions.append((meta.group(1), int(meta.group(2)),
                             float(meta.group(3))))
    return sessions


def main(argv):
    mode = argv[1] if len(argv) > 1 else "write"
    if mode == "write":
        out, summ = write_session(dataset=argv[2] if len(argv) > 2 else None)
        print(f"протокол сессии {summ['date']}: {summ['records']} разборов, "
              f"средний score {summ['avg']:.2f} → {out}")
    elif mode == "status":
        sessions = status()
        if not sessions:
            print("сессий обучения нет")
            return
        print("дата        разборов  avg   тренд")
        prev_avg = None
        for date, n, avg in sessions:
            trend = ""
            if prev_avg is not None:
                diff = avg - prev_avg
                trend = ("↑" if diff > 0.05 else "↓" if diff < -0.05 else "=") \
                    + f" {diff:+.2f}"
            print(f"{date}  {n:>8}  {avg:.2f}  {trend}")
            prev_avg = avg
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
