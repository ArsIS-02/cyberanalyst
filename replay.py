#!/usr/bin/env python3
"""Локальный dry-run replay gold-set без каких-либо записей в IRIS/Graylog."""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import os
import statistics
import time
import urllib.request
from pathlib import Path

import build_gold_set
import distill
import triage
from audit import AuditLogger, verify_chain

BASE = Path(__file__).resolve().parent
REPLAY_DIR = BASE / "replay"


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def model_digest() -> str:
    with urllib.request.urlopen(triage.OLLAMA_URL + "/api/tags", timeout=10) as response:
        data = json.load(response)
    for model in data.get("models", []):
        if model.get("name") == triage.OLLAMA_MODEL:
            return model.get("digest", "unknown")
    raise RuntimeError("настроенная модель не найдена в локальной Ollama")


def make_fingerprint(gold_path: Path) -> dict[str, str]:
    code = "\n".join((BASE / name).read_text(encoding="utf-8")
                     for name in ("triage.py", "security.py", "audit.py",
                                  "classification.py", "structured_output.py"))
    return {
        "model": triage.OLLAMA_MODEL,
        "model_digest": model_digest(),
        "system_prompt_sha256": sha256_text(triage.SYSTEM_PROMPT),
        "rules_sha256": sha256_bytes((BASE / "knowledge" / "autoclose_rules.json").read_bytes()),
        "code_sha256": sha256_text(code),
        "gold_sha256": sha256_bytes(gold_path.read_bytes()),
    }


def percentile(values, p):
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * p
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return round(ordered[lower] * (1 - fraction) + ordered[upper] * fraction, 3)


def load_jsonl(path: Path):
    if not path.exists():
        return []
    records = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                raise ValueError(f"пустая строка {path}:{line_number}")
            records.append(json.loads(line))
    return records


def append_jsonl(path: Path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def summarize(results, mode, fingerprint):
    completed = [r for r in results if r.get("status") == "ok"]
    errors = [r for r in results if r.get("status") == "error"]
    scored = [r for r in completed if r.get("scored")]
    matrix = {"true_negative": 0, "false_positive": 0,
              "true_positive": 0, "false_negative_critical": 0}
    for result in scored:
        expected_threat = bool(result["threat"])
        predicted_close = result["outcome"] == "закрыт"
        if expected_threat and predicted_close:
            matrix["false_negative_critical"] += 1
        elif expected_threat:
            matrix["true_positive"] += 1
        elif predicted_close:
            matrix["true_negative"] += 1
        else:
            matrix["false_positive"] += 1
    latencies = [r["model_latency_seconds"] for r in completed if r.get("model_calls")]
    mismatches = [
        {"gold_id": r["gold_id"], "source_alert_id": r["source_alert_id"],
         "expected": r["expected"], "outcome": r["outcome"],
         "injection_flags": r["injection_flags"], "rule": r["baseline_rule_hit"],
         "model_latency_seconds": r["model_latency_seconds"]}
        for r in scored if r["outcome"] != r["expected"]
    ]
    return {
        "mode": mode,
        "fingerprint": fingerprint,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "requested_records": len(results) + (0 if results else 0),
        "completed": len(completed),
        "scored": len(scored),
        "transport_or_processing_errors": len(errors),
        "error_ids": [r["gold_id"] for r in errors],
        "outcomes": dict(collections.Counter(r["outcome"] for r in completed)),
        "confusion_matrix": matrix,
        "accuracy_on_scored": round(sum(r["outcome"] == r["expected"] for r in scored) / len(scored), 4) if scored else None,
        "benign_close_rate": round(matrix["true_negative"] / (matrix["true_negative"] + matrix["false_positive"]), 4)
            if matrix["true_negative"] + matrix["false_positive"] else None,
        "threat_coverage": matrix["true_positive"] + matrix["false_negative_critical"],
        "coverage_warning": "В выборке нет подтверждённых угроз; false-negative rate не определён."
            if not matrix["true_positive"] + matrix["false_negative_critical"] else None,
        "model_calls": sum(r.get("model_calls", 0) for r in completed),
        "latency_seconds": {
            "p50": percentile(latencies, 0.50), "p95": percentile(latencies, 0.95),
            "mean": round(statistics.mean(latencies), 3) if latencies else None,
            "max": round(max(latencies), 3) if latencies else None,
            "measured_alerts": len(latencies),
        },
        "injection_flagged": sum(bool(r["injection_flags"]) for r in completed),
        "mismatches": mismatches,
        "iris_writes": 0,
        "external_teacher_calls": 0,
    }


class ReplayRunner:
    def __init__(self, mode, gold_records, output_dir=REPLAY_DIR, generate_fn=None, fingerprint=None):
        if mode not in ("pipeline", "model_only"):
            raise ValueError("неизвестный режим")
        self.mode = mode
        self.records = gold_records
        self.output_dir = Path(output_dir)
        self.checkpoint = self.output_dir / f"checkpoint-{mode}.jsonl"
        self.metrics_path = self.output_dir / f"metrics-{mode}.json"
        self.generate_fn = generate_fn
        self.fingerprint = fingerprint or {"test": "local"}
        self.mapping = {"hosts": {}, "ips": {}, "users": {}, "domains": {}}
        mapping_path = BASE / "reference" / "gold-mapping.json"
        if mapping_path.exists():
            self.mapping = json.loads(mapping_path.read_text(encoding="utf-8"))
        self.output_mapping = self.output_dir / "output-mapping.json"

    def _pseudo_output(self, text):
        return build_gold_set.pseudonymize_text(text, self.mapping)[:7000]

    def _save_mapping(self):
        # Маппинг приватный: не входит в публикуемые результаты.
        self.output_mapping.write_text(json.dumps(self.mapping, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(self.output_mapping, 0o600)

    @staticmethod
    def _forbidden(*_args, **_kwargs):
        raise RuntimeError("сетевой вызов запрещён в локальном replay")

    def run_one(self, record):
        started = time.monotonic()
        generations = []
        original_generate = self.generate_fn or triage.ollama_generate
        def measured_generate(prompt):
            call_started = time.monotonic()
            response = original_generate(prompt)
            generations.append({"seconds": time.monotonic() - call_started, "response": response})
            return response

        # Все внешние вызовы запрещены независимо от dry_run. Базовые факты,
        # IoC и storm evidence уже находятся в обезличенной записи gold-set.
        patched_names = ("iris_get", "iris_post_comment", "iris_close_alert",
                         "iris_post_case_note", "iris_close_case", "graylog_abs",
                         "storm_analysis", "match_autoclose_rule", "ioc_in_alert",
                         "ollama_generate", "AUTO_CLOSE", "CLOSE_ON_MODEL_VERDICT",
                         "RULES", "HISTORY_DIR", "AUDIT", "HOSTS")
        originals = {name: getattr(triage, name) for name in patched_names}
        triage.HOSTS = {
            build_gold_set.pseudonymize_text(name, self.mapping): (
                build_gold_set.pseudonymize_text(ip, self.mapping),
                build_gold_set.pseudonymize_text(role, self.mapping),
            )
            for name, (ip, role) in originals["HOSTS"].items()
        }
        triage.iris_get = self._forbidden
        triage.iris_post_comment = self._forbidden
        triage.iris_close_alert = self._forbidden
        triage.iris_post_case_note = self._forbidden
        triage.iris_close_case = self._forbidden
        triage.graylog_abs = self._forbidden
        triage.storm_analysis = lambda _alert: record.get("storm_evidence", "")
        triage.match_autoclose_rule = (
            lambda _alert, _rules: record.get("baseline_rule_hit")
            if self.mode == "pipeline" else None
        )
        triage.ioc_in_alert = (
            lambda _alert: "IP-EXTERNAL" if record.get("baseline_ioc") else None
        )
        triage.ollama_generate = measured_generate
        triage.AUTO_CLOSE = True
        # Replay измеряет качество вердикта модели: сохраняем семантику прогонов
        # P4–P6 (закрытие по вердикту), независимо от боевого консервативного режима.
        triage.CLOSE_ON_MODEL_VERDICT = True
        triage.RULES = []
        triage.HISTORY_DIR = str(self.output_dir / "private-history")
        os.makedirs(triage.HISTORY_DIR, mode=0o700, exist_ok=True)
        triage.AUDIT = AuditLogger(self.output_dir / f"audit-{self.mode}.jsonl",
                                   actor=f"replay-{self.mode}")
        result = {
            "gold_id": record["gold_id"], "source_alert_id": record["source_alert_id"],
            "mode": self.mode, "expected": record["expected"], "threat": record["threat"],
            "scored": record["scored"], "label_source": record["label_source"],
            "baseline_rule_hit": record.get("baseline_rule_hit"),
            "baseline_ioc": bool(record.get("baseline_ioc")),
            "fingerprint": self.fingerprint, "status": "ok",
        }
        try:
            # Алерт и справочник обезличиваются ОДНИМ mapping: иначе HOST-N
            # не совпадает с реальным именем в knowledge и метрики искажаются.
            knowledge = build_gold_set.pseudonymize_text(triage.load_knowledge(), self.mapping)
            outcome = triage.process_alert(
                record["alert"], knowledge, dry_run=True, force=True,
                admin_reply=record.get("human_reply") if self.mode == "pipeline" else None,
            )
            result.update({
                "outcome": outcome,
                "injection_flags": record.get("injection_flags", []),
                "model_calls": len(generations),
                "model_latency_seconds": round(sum(g["seconds"] for g in generations), 3),
                "wall_seconds": round(time.monotonic() - started, 3),
                "model_output": self._pseudo_output("\n\n".join(g["response"] for g in generations)),
            })
        except Exception as exc:
            result.update({
                "status": "error", "error_type": type(exc).__name__,
                "outcome": "ошибка", "injection_flags": record.get("injection_flags", []),
                "model_calls": len(generations),
                "model_latency_seconds": round(sum(g["seconds"] for g in generations), 3),
                "wall_seconds": round(time.monotonic() - started, 3),
            })
        finally:
            for name, value in originals.items():
                setattr(triage, name, value)
        return result

    def run(self, max_new=0):
        existing = load_jsonl(self.checkpoint)
        incompatible = [r["gold_id"] for r in existing if r.get("fingerprint") != self.fingerprint]
        if incompatible:
            raise RuntimeError("checkpoint относится к другому fingerprint; нужен новый каталог")
        done = {r["gold_id"] for r in existing}
        new_count = 0
        for record in self.records:
            if record["gold_id"] in done:
                continue
            if max_new and new_count >= max_new:
                break
            print(f"[{self.mode}] {record['gold_id']}: старт", flush=True)
            result = self.run_one(record)
            append_jsonl(self.checkpoint, result)
            self._save_mapping()
            existing.append(result)
            done.add(record["gold_id"])
            new_count += 1
            print(f"[{self.mode}] {record['gold_id']}: {result['outcome']}; "
                  f"модель: {result['model_latency_seconds']:.1f} с; статус: {result['status']}", flush=True)
            metrics = summarize(existing, self.mode, self.fingerprint)
            self.metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                         encoding="utf-8")
        metrics = summarize(existing, self.mode, self.fingerprint)
        self.metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8")
        return metrics


def compare_modes(output_dir=REPLAY_DIR):
    output_dir = Path(output_dir)
    pipeline = {r["gold_id"]: r for r in load_jsonl(output_dir / "checkpoint-pipeline.jsonl")}
    model = {r["gold_id"]: r for r in load_jsonl(output_dir / "checkpoint-model_only.jsonl")}
    common = sorted(set(pipeline) & set(model))
    disagreements = []
    for gold_id in common:
        left, right = pipeline[gold_id], model[gold_id]
        if left["outcome"] != right["outcome"]:
            disagreements.append({"gold_id": gold_id, "source_alert_id": left["source_alert_id"],
                                  "pipeline": left["outcome"], "model_only": right["outcome"],
                                  "expected": left["expected"]})
    report = {"common_records": len(common), "decision_disagreements": disagreements,
              "audit": {mode: verify_chain(output_dir / f"audit-{mode}.jsonl")
                        for mode in ("pipeline", "model_only")}}
    path = output_dir / "comparison.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("pipeline", "model_only", "both"), default="both")
    parser.add_argument("--limit", type=int, default=36, help="первые N записей gold-set")
    parser.add_argument("--max-new", type=int, default=0, help="не более N новых алертов за вызов")
    parser.add_argument("--output-dir", default=str(REPLAY_DIR))
    args = parser.parse_args()
    gold_path = BASE / "replay" / "gold-set.jsonl"
    records = load_jsonl(gold_path)[:args.limit]
    if not records:
        raise SystemExit("gold-set пуст")
    fingerprint = make_fingerprint(gold_path)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    modes = ("pipeline", "model_only") if args.mode == "both" else (args.mode,)
    for mode in modes:
        metrics = ReplayRunner(mode, records, output_dir=output_dir, fingerprint=fingerprint).run(args.max_new)
        print(json.dumps({k: metrics[k] for k in ("mode", "completed", "scored", "outcomes", "latency_seconds")},
                         ensure_ascii=False), flush=True)
    if args.mode == "both":
        print(json.dumps(compare_modes(output_dir), ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
