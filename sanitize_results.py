#!/usr/bin/env python3
"""Создаёт отдельную обезличенную копию результатов replay."""
import json
import os
from pathlib import Path

import build_gold_set

BASE = Path(__file__).resolve().parent
SOURCE = BASE / "replay" / "final-v2"
TARGET = BASE / "replay" / "public-v2"


def load_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main():
    mapping = json.loads((BASE / "reference" / "gold-mapping.json").read_text(encoding="utf-8"))
    TARGET.mkdir(parents=True, exist_ok=True)

    exports = []
    gold = build_gold_set.pseudo(load_jsonl(BASE / "replay" / "gold-set.jsonl"), mapping)
    exports.append(("gold-set.jsonl", gold))

    for mode in ("pipeline", "model_only"):
        rows = load_jsonl(SOURCE / f"checkpoint-{mode}.jsonl")
        for row in rows:
            row.pop("model_output", None)
        exports.append((f"checkpoint-{mode}.jsonl", build_gold_set.pseudo(rows, mapping)))

    for name in ("metrics-pipeline.json", "metrics-model_only.json", "comparison.json"):
        value = json.loads((SOURCE / name).read_text(encoding="utf-8"))
        exports.append((name, build_gold_set.pseudo(value, mapping)))

    for name, value in exports:
        path = TARGET / name
        if name.endswith(".jsonl"):
            text = "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in value)
        else:
            text = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        path.write_text(text, encoding="utf-8")

    # Сырые черновики остаются только в приватной рабочей области.
    private_files = [BASE / "replay" / "gold-set.jsonl", BASE / "reference" / "gold-mapping.json"]
    private_files += list(SOURCE.glob("checkpoint-*.jsonl"))
    private_files += list(SOURCE.glob("*mapping.json"))
    private_files += list((SOURCE / "private-history").glob("*"))
    for path in private_files:
        if path.is_file():
            os.chmod(path, 0o600)

    findings = {path.name: build_gold_set.privacy_scan(path) for path in sorted(TARGET.glob("*.json*"))}
    report = {
        "source_records": len(gold),
        "pipeline_records": len(exports[1][1]),
        "model_only_records": len(exports[2][1]),
        "model_outputs_included": False,
        "raw_files_retained_privately": True,
        "privacy_scan_findings": findings,
        "clean": not any(findings.values()),
    }
    (TARGET / "privacy-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
