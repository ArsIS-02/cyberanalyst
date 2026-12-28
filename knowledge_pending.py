#!/usr/bin/env python3
"""Карантин паттернов, предложенных моделью.

Единственный автоматический статус — pending. В модуле намеренно нет функции
активации: перенос в действующий autoclose_rules.json выполняет человек после
проверки доказательств и регулярных выражений.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterable

from security import sanitize_untrusted


class PendingStore:
    def __init__(self, root: str | os.PathLike[str]):
        self.root = Path(root)
        self.pending_dir = self.root / "pending"
        self.pending_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _evidence_hashes(evidence: Iterable[Any]) -> list[str]:
        result = []
        for item in evidence:
            if isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item):
                digest = item
            else:
                raw = json.dumps(item, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
                digest = hashlib.sha256(raw).hexdigest()
            if digest not in result:
                result.append(digest)
        return result

    def propose(self, *, name: str, title_re: str, fields_re: str,
                evidence: Iterable[Any], source: str, rationale: str = "") -> dict[str, Any]:
        if not name.strip() or len(name) > 160:
            raise ValueError("name обязателен и ограничен 160 символами")
        for label, expression in (("title_re", title_re), ("fields_re", fields_re)):
            if not expression or len(expression) > 512:
                raise ValueError(f"{label} обязателен и ограничен 512 символами")
            try:
                re.compile(expression)
            except re.error as exc:
                raise ValueError(f"некорректный {label}: {exc}") from exc
        hashes = self._evidence_hashes(evidence)
        if not hashes:
            raise ValueError("нужно хотя бы одно доказательство")
        clean_rationale = sanitize_untrusted(rationale, source="model_proposal", max_chars=3000)
        canonical = json.dumps({"name": name, "title_re": title_re, "fields_re": fields_re},
                               ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        proposal_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20]
        path = self.pending_dir / f"{proposal_id}.json"
        if path.exists():
            with path.open(encoding="utf-8") as handle:
                return json.load(handle)
        proposal = {
            "proposal_id": proposal_id,
            "status": "pending",
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "proposed_by": "local_model",
            "source": str(source)[:200],
            "name": name.strip(),
            "title_re": title_re,
            "fields_re": fields_re,
            "rationale": clean_rationale.text,
            "injection_flags": list(clean_rationale.flags),
            "evidence_hashes": hashes,
            "activation": "manual_review_required",
        }
        fd, temp_path = tempfile.mkstemp(prefix=".proposal-", dir=self.pending_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(proposal, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
            os.replace(temp_path, path)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)
        return proposal

    def list_pending(self) -> list[dict[str, Any]]:
        proposals = []
        for path in sorted(self.pending_dir.glob("*.json")):
            with path.open(encoding="utf-8") as handle:
                item = json.load(handle)
            if item.get("status") == "pending":
                proposals.append(item)
        return proposals
