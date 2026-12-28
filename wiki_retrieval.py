#!/usr/bin/env python3
"""Offline keyword/embedding retrieval for the local HomeWiki export.

Only stdlib is used. The cache contains hashes and float32 vectors, never article
text. It is private operational data and must not be committed to Git.
"""
from __future__ import annotations

import array
import base64
import datetime as dt
import hashlib
import json
import math
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

INDEX_VERSION = 1
DEFAULT_MODEL = "nomic-embed-text:latest"
DEFAULT_CHUNK_SIZE = 1200
DEFAULT_CHUNK_OVERLAP = 150
STOPWORDS = {
    "macos", "system", "count", "сводка", "раз", "сутки", "для", "или",
    "при", "это", "как", "все", "его", "нет", "the", "and",
}


def sha256_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_documents(wiki_dir):
    """Load article text, excluding the generated index and temporary files."""
    root = Path(wiki_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"каталог вики не найден: {root}")
    documents = {}
    for path in sorted(root.glob("*.md")):
        if path.name == "_index.md" or path.name.startswith("."):
            continue
        documents[path.stem] = path.read_text(encoding="utf-8")
    if not documents:
        raise ValueError(f"в каталоге нет статей: {root}")
    return documents


def corpus_fingerprint(documents):
    payload = "\n".join(
        f"{article_id}\0{sha256_text(text)}" for article_id, text in sorted(documents.items())
    )
    return sha256_text(payload)


def chunk_documents(documents, chunk_size=DEFAULT_CHUNK_SIZE, overlap=DEFAULT_CHUNK_OVERLAP):
    if chunk_size < 200 or overlap < 0 or overlap >= chunk_size // 2:
        raise ValueError("некорректные chunk_size/overlap")
    chunks = []
    for article_id, text in sorted(documents.items()):
        source_sha256 = sha256_text(text)
        title = text.splitlines()[0].lstrip("# ").strip() if text.splitlines() else article_id
        start = 0
        index = 0
        while start < len(text):
            end = min(start + chunk_size, len(text))
            segment = text[start:end].strip()
            if segment:
                chunk_text = f"{title}\n{segment}"
                chunk_sha256 = sha256_text(f"{article_id}\0{chunk_text}")
                chunks.append({
                    "article_id": article_id,
                    "chunk_index": index,
                    "text": chunk_text,
                    "source_sha256": source_sha256,
                    "chunk_sha256": chunk_sha256,
                })
                index += 1
            if end == len(text):
                break
            start = end - overlap
    return chunks


def keyword_search(documents, query, top_k=5, min_score=4):
    """The legacy frequency baseline used by the former production wiki RAG."""
    tokens = {t.lower().strip("-:()=.,|'\"") for t in re.split(r"[\s/|]+", query)}
    tokens = {t for t in tokens if len(t) >= 4 and t not in STOPWORDS}
    if not tokens:
        return []
    results = []
    for article_id, text in documents.items():
        low = text.lower()
        score = sum(low.count(token) for token in tokens)
        if score >= min_score:
            results.append({"article_id": article_id, "score": float(score)})
    results.sort(key=lambda item: (-item["score"], item["article_id"]))
    return results[:top_k]


def normalize(vector):
    length = math.sqrt(math.fsum(value * value for value in vector))
    if not length or not math.isfinite(length):
        raise ValueError("получен нулевой или нечисловой эмбеддинг")
    return [value / length for value in vector]


def pack_vector(vector):
    values = array.array("f", vector)
    if sys.byteorder != "little":
        values.byteswap()
    return base64.b64encode(values.tobytes()).decode("ascii")


def unpack_vector(encoded, dimensions):
    raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    if len(raw) != dimensions * 4:
        raise ValueError("повреждённый вектор в кэше")
    values = array.array("f")
    values.frombytes(raw)
    if sys.byteorder != "little":
        values.byteswap()
    return list(values)


class OllamaEmbedder:
    def __init__(self, base_url="http://127.0.0.1:11434", model=DEFAULT_MODEL, timeout=120):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def _post(self, path, payload):
        request = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return json.load(response)

    def digest(self):
        with urllib.request.urlopen(self.base_url + "/api/tags", timeout=15) as response:
            data = json.load(response)
        for model in data.get("models", []):
            if model.get("name") == self.model or model.get("model") == self.model:
                return model.get("digest", "unknown")
        raise RuntimeError(f"модель эмбеддингов не найдена: {self.model}")

    def embed(self, texts, prefix="search_document"):
        if not texts:
            return []
        payload = {"model": self.model, "input": [f"{prefix}: {text}" for text in texts]}
        data = self._post("/api/embed", payload)
        vectors = data.get("embeddings")
        if not isinstance(vectors, list) or len(vectors) != len(texts):
            raise RuntimeError("Ollama вернула неожиданное число эмбеддингов")
        return [normalize(vector) for vector in vectors]


def _signature(embedder, chunk_size, overlap):
    return {
        "index_version": INDEX_VERSION,
        "model": embedder.model,
        "model_digest": embedder.digest(),
        "chunk_size": chunk_size,
        "overlap": overlap,
        "vector_encoding": "float32-le-base64",
    }


def _read_cache(cache_path, signature):
    path = Path(cache_path)
    if not path.exists():
        return {}, None
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("signature") != signature:
        return {}, data
    dimensions = data.get("dimensions")
    vectors = {}
    for item in data.get("chunks", []):
        vectors[item["chunk_sha256"]] = unpack_vector(item["vector"], dimensions)
    return vectors, data


def _write_cache(cache_path, signature, dimensions, chunks, vectors):
    path = Path(cache_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    records = []
    for chunk in chunks:
        vector = vectors.get(chunk["chunk_sha256"])
        if vector is None:
            continue
        records.append({
            "article_id": chunk["article_id"],
            "chunk_index": chunk["chunk_index"],
            "source_sha256": chunk["source_sha256"],
            "chunk_sha256": chunk["chunk_sha256"],
            "vector": pack_vector(vector),
        })
    payload = {
        "signature": signature,
        "dimensions": dimensions,
        "source_articles": len({chunk["article_id"] for chunk in chunks}),
        "chunks": records,
        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def build_index(documents, embedder, cache_path, chunk_size=DEFAULT_CHUNK_SIZE,
                overlap=DEFAULT_CHUNK_OVERLAP, batch_size=16, progress=None):
    """Build/resume the embedding cache and return chunks, vectors and stats."""
    if batch_size < 1:
        raise ValueError("batch_size должен быть положительным")
    started = time.monotonic()
    chunks = chunk_documents(documents, chunk_size, overlap)
    signature = _signature(embedder, chunk_size, overlap)
    vectors, _old_cache = _read_cache(cache_path, signature)
    current_ids = {chunk["chunk_sha256"] for chunk in chunks}
    vectors = {key: value for key, value in vectors.items() if key in current_ids}
    reused = len(vectors)
    missing = [chunk for chunk in chunks if chunk["chunk_sha256"] not in vectors]
    computed = 0
    for offset in range(0, len(missing), batch_size):
        batch = missing[offset:offset + batch_size]
        embedded = embedder.embed([chunk["text"] for chunk in batch])
        for chunk, vector in zip(batch, embedded):
            vectors[chunk["chunk_sha256"]] = vector
            computed += 1
        if computed % (batch_size * 10) == 0 or offset + batch_size >= len(missing):
            dimensions = len(next(iter(vectors.values())))
            _write_cache(cache_path, signature, dimensions, chunks, vectors)
        if progress:
            progress(f"embeddings: {computed}/{len(missing)} новых; кэш: {reused}")
    if not vectors:
        raise RuntimeError("не удалось построить ни одного эмбеддинга")
    dimensions = len(next(iter(vectors.values())))
    if any(len(vector) != dimensions for vector in vectors.values()):
        raise RuntimeError("размерности эмбеддингов не совпадают")
    _write_cache(cache_path, signature, dimensions, chunks, vectors)
    stats = {
        "articles": len(documents),
        "chunks": len(chunks),
        "dimensions": dimensions,
        "computed_embeddings": computed,
        "reused_embeddings": reused,
        "build_seconds": round(time.monotonic() - started, 3),
        "corpus_sha256": corpus_fingerprint(documents),
        "model": signature["model"],
        "model_digest": signature["model_digest"],
    }
    return chunks, vectors, stats


def semantic_search(chunks, vectors, query_vector, top_k=5, min_score=None):
    """Rank articles by their best chunk cosine similarity (normalized vectors)."""
    best = {}
    for chunk in chunks:
        vector = vectors.get(chunk["chunk_sha256"])
        if vector is None:
            continue
        score = math.fsum(left * right for left, right in zip(query_vector, vector))
        article_id = chunk["article_id"]
        if article_id not in best or score > best[article_id]:
            best[article_id] = score
    results = [
        {"article_id": article_id, "score": score}
        for article_id, score in best.items()
        if min_score is None or score >= min_score
    ]
    results.sort(key=lambda item: (-item["score"], item["article_id"]))
    return results[:top_k]
