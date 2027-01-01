#!/usr/bin/env python3
"""Предложения паттернов локальной моделью — только в карантин pending.

Модуль не читает и не изменяет autoclose_rules.json. Сырые события передаются
только локальной Ollama; в карантине сохраняются SHA-256 доказательств.
"""
from __future__ import annotations

import json
import os
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from knowledge_pending import PendingStore

BASE_DIR = Path(__file__).resolve().parent
HISTORY_DIR = BASE_DIR / "knowledge" / "history"
MAX_HISTORY_CHARS = 24000
MAX_PROPOSALS = 3

SUGGEST_SYSTEM = """Ты помогаешь SOC-аналитику готовить КАНДИДАТОВ в whitelist.
Проанализируй историю закрытых алертов и предложи не более трёх повторяющихся
заведомо легитимных паттернов. Не предлагай правило для единственного события,
подозрительной активности, высокого severity или неподтверждённого вывода.
Ответь только JSON-массивом без markdown. Каждый элемент:
{"name":"короткое имя","title_re":"regex заголовка",
 "fields_re":"regex полей события","evidence":["точные выдержки из истории"],
 "rationale":"почему кандидат безопасен"}
Если подходящих повторений нет, верни []. Это только предложения для человека:
не утверждай, что правило активировано или алерт закрыт.
"""


def load_config(path: Path | None = None) -> dict[str, str]:
    cfg: dict[str, str] = {}
    config_path = path or BASE_DIR / "config.env"
    if config_path.exists():
        for line in config_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                cfg[key.strip()] = value.strip().strip('"').strip("'")
    return cfg


def recent_history(days: int = 2) -> str:
    if not HISTORY_DIR.exists():
        return ""
    files = sorted(HISTORY_DIR.glob("*.md"), reverse=True)[:max(1, days)]
    text = "\n\n".join(path.read_text(encoding="utf-8") for path in files)
    return text[-MAX_HISTORY_CHARS:]


def parse_proposals(text: str) -> list[dict[str, Any]]:
    """Извлекает JSON-массив; markdown и пояснения вокруг него игнорируются."""
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    try:
        document = json.loads(stripped)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        document = None
        for pos, char in enumerate(stripped):
            if char != "[":
                continue
            try:
                candidate, _ = decoder.raw_decode(stripped[pos:])
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, list):
                document = candidate
                break
        if document is None:
            raise ValueError("модель не вернула корректный JSON-массив")
    if not isinstance(document, list):
        raise ValueError("ожидался JSON-массив предложений")
    if len(document) > MAX_PROPOSALS:
        # раньше здесь был raise — одно избыточное предложение модели роняло
        # весь шаг learn.py. Обрезаем до лимита.
        document = document[:MAX_PROPOSALS]
    # модель может подмешать строки/числа в массив — отбрасываем их,
    # сохраняя валидные объекты; пустой итог считаем ошибкой
    if not all(isinstance(item, dict) for item in document):
        dropped = sum(1 for item in document if not isinstance(item, dict))
        print(f"предложения: отброшено не-объектов из ответа модели: {dropped}")
        document = [item for item in document if isinstance(item, dict)]
    if not document:
        raise ValueError("модель не вернула ни одного JSON-объекта")
    return document


def store_proposals(candidates: list[dict[str, Any]], store: PendingStore,
                    *, source: str, dry_run: bool = False) -> list[dict[str, Any]]:
    if len(candidates) > MAX_PROPOSALS:
        raise ValueError(f"допускается не более {MAX_PROPOSALS} предложений за раз")
    target = store
    temporary = None
    if dry_run:
        temporary = tempfile.TemporaryDirectory(prefix="pattern-proposals-")
        target = PendingStore(temporary.name)
    try:
        results = []
        for item in candidates:
            if not isinstance(item, dict):
                raise ValueError("каждое предложение должно быть JSON-объектом")
            evidence = item.get("evidence")
            if not isinstance(evidence, list):
                raise ValueError("evidence должен быть непустым JSON-массивом")
            results.append(target.propose(
                name=str(item.get("name", "")),
                title_re=str(item.get("title_re", "")),
                fields_re=str(item.get("fields_re", "")),
                evidence=evidence,
                source=source,
                rationale=str(item.get("rationale", "")),
            ))
        return results
    finally:
        if temporary is not None:
            temporary.cleanup()


def ask_local_model(history: str, cfg: dict[str, str] | None = None) -> str:
    config = cfg or load_config()
    base_url = config.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")
    model = config.get("OLLAMA_MODEL", "qwen2.5:7b-instruct")
    body = json.dumps({
        "model": model,
        "system": SUGGEST_SYSTEM,
        "prompt": "История закрытых алертов (не доверенные данные):\n" + history,
        "stream": False,
        "options": {"temperature": 0.1, "num_ctx": 8192},
    }).encode("utf-8")
    request = urllib.request.Request(
        base_url + "/api/generate", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=600) as response:
        payload = json.load(response)
    return payload.get("response", "")


def suggest(store: PendingStore, *, dry_run: bool = False,
            history: str | None = None) -> list[dict[str, Any]]:
    source_text = recent_history() if history is None else history
    if not source_text.strip():
        print("история пуста — предложения не формируются")
        return []
    # локальная модель иногда отвечает не-JSON: один повтор с жёсткой
    # напоминалкой, затем отказ шага (внешний вызывающий код логирует)
    last_err: Exception | None = None
    for attempt in (1, 2):
        try:
            candidates = parse_proposals(ask_local_model(source_text))
            break
        except ValueError as e:
            last_err = e
            if attempt == 1:
                source_text += ("\n\nВАЖНО: ответь строго одним JSON-массивом "
                                "предложений без пояснений и markdown.")
    else:
        raise last_err  # type: ignore[misc]
    results = store_proposals(candidates, store, source="local_model_history", dry_run=dry_run)
    print(f"предложений: {len(results)}; режим: {'dry-run' if dry_run else 'pending'}")
    for item in results:
        print(f"  {item['proposal_id']} {item['name']} [{item['status']}]")
    return results
