#!/usr/bin/env python3
"""Evaluate local wiki retrieval without IRIS writes or external API calls."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import time
from pathlib import Path

import wiki_retrieval as retrieval

BASE = Path(__file__).resolve().parent


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def ranking_metrics(gold, rankings, top_k=5):
    positive = [item for item in gold if item["expected"]]
    recalls = {}
    for k in (1, 3, 5):
        recalls[f"recall_at_{k}"] = round(sum(
            any(result["article_id"] in item["expected"] for result in rankings[item["id"]][:k])
            for item in positive
        ) / len(positive), 4) if positive else None
    reciprocal = []
    ndcgs = []
    returned = 0
    irrelevant = 0
    for item in positive:
        results = rankings[item["id"]][:top_k]
        first_rank = next((index for index, result in enumerate(results, 1)
                           if result["article_id"] in item["expected"]), None)
        reciprocal.append(1.0 / first_rank if first_rank else 0.0)
        dcg = sum(1.0 / math.log2(index + 1) for index, result in enumerate(results, 1)
                  if result["article_id"] in item["expected"])
        ideal = sum(1.0 / math.log2(index + 1)
                    for index in range(1, min(len(item["expected"]), top_k) + 1))
        ndcgs.append(dcg / ideal if ideal else 0.0)
        returned += len(results)
        irrelevant += sum(result["article_id"] not in item["expected"] for result in results)
    return {
        "positive_queries": len(positive),
        **recalls,
        "mrr_at_5": round(sum(reciprocal) / len(reciprocal), 4) if reciprocal else None,
        "ndcg_at_5": round(sum(ndcgs) / len(ndcgs), 4) if ndcgs else None,
        "non_relevant_share_at_5": round(irrelevant / returned, 4) if returned else None,
        "returned_results": returned,
    }


def operating_metrics(gold, rankings, top_k=2):
    positive = [item for item in gold if item["expected"]]
    negative = [item for item in gold if not item["expected"]]
    relevant = sum(
        any(result["article_id"] in item["expected"] for result in rankings[item["id"]][:top_k])
        for item in positive
    )
    abstained = sum(not rankings[item["id"]][:top_k] for item in negative)
    return {
        "top_k": top_k,
        "positive_recall": round(relevant / len(positive), 4) if positive else None,
        "negative_queries": len(negative),
        "negative_abstention_rate": round(abstained / len(negative), 4) if negative else None,
        "negative_false_return_rate": round(1 - abstained / len(negative), 4) if negative else None,
    }


def write_json(path, data, private=False):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    if private:
        os.chmod(target, 0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wiki-dir", default=str(BASE / "knowledge" / "wiki"))
    parser.add_argument("--gold", default=str(BASE / "evaluation" / "retrieval-gold.json"))
    parser.add_argument("--cache", default=str(BASE / ".cache" / "wiki-retrieval-index.json"))
    parser.add_argument("--output", default=str(BASE / "evaluation" / "p2" / "retrieval-metrics.json"))
    parser.add_argument("--details", default=str(BASE / ".cache" / "retrieval-details-private.json"))
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--model", default=retrieval.DEFAULT_MODEL)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--semantic-threshold", type=float, default=0.75)
    parser.add_argument("--keyword-threshold", type=float, default=4)
    args = parser.parse_args()

    started = time.monotonic()
    documents = retrieval.load_documents(args.wiki_dir)
    gold_data = json.loads(Path(args.gold).read_text(encoding="utf-8"))
    gold = gold_data["queries"]
    ids = [item["id"] for item in gold]
    if len(ids) != len(set(ids)):
        raise ValueError("id запросов gold-set должны быть уникальны")
    for item in gold:
        if not isinstance(item["expected"], list):
            raise ValueError(f"expected должен быть списком: {item['id']}")
        unknown = set(item["expected"]) - set(documents)
        if unknown:
            raise ValueError(f"неизвестные эталонные статьи для {item['id']}: {sorted(unknown)}")
    if not any(item["expected"] for item in gold) or not any(not item["expected"] for item in gold):
        raise ValueError("gold-set должен содержать положительные и отрицательные запросы")

    embedder = retrieval.OllamaEmbedder(args.ollama_url, args.model)
    chunks, vectors, index_stats = retrieval.build_index(
        documents, embedder, args.cache, batch_size=args.batch_size,
        progress=lambda message: print(message, flush=True),
    )
    query_started = time.monotonic()
    query_vectors = embedder.embed([item["query"] for item in gold], prefix="search_query")
    query_seconds = time.monotonic() - query_started

    keyword_rankings = {}
    semantic_rankings = {}
    keyword_operating = {}
    semantic_operating = {}
    details = []
    for item, query_vector in zip(gold, query_vectors):
        query_id = item["id"]
        keyword = retrieval.keyword_search(
            documents, item["query"], top_k=5, min_score=args.keyword_threshold)
        semantic = retrieval.semantic_search(chunks, vectors, query_vector, top_k=5)
        keyword_rankings[query_id] = keyword
        semantic_rankings[query_id] = semantic
        keyword_operating[query_id] = keyword[:2]
        semantic_operating[query_id] = retrieval.semantic_search(
            chunks, vectors, query_vector, top_k=2, min_score=args.semantic_threshold)
        details.append({
            **item,
            "keyword": keyword,
            "semantic": semantic,
            "semantic_operating": semantic_operating[query_id],
        })
        print(f"оценён {query_id}", flush=True)

    thresholds = {}
    for threshold in (0.65, 0.70, 0.75, 0.80, 0.85, 0.90):
        current = {
            item["id"]: retrieval.semantic_search(
                chunks, vectors, query_vector, top_k=2, min_score=threshold)
            for item, query_vector in zip(gold, query_vectors)
        }
        thresholds[str(round(threshold, 2))] = operating_metrics(gold, current)

    keyword_metrics = ranking_metrics(gold, keyword_rankings)
    semantic_metrics = ranking_metrics(gold, semantic_rankings)
    fingerprint = {
        "gold_sha256": sha256_file(args.gold),
        "retrieval_code_sha256": sha256_file(BASE / "wiki_retrieval.py"),
        "evaluation_code_sha256": sha256_file(Path(__file__)),
        "corpus_sha256": index_stats["corpus_sha256"],
        "model": index_stats["model"],
        "model_digest": index_stats["model_digest"],
    }
    metrics = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "scope": "offline exploratory evaluation; production wiki RAG remains disabled",
        "fingerprint": fingerprint,
        "corpus": {key: index_stats[key] for key in ("articles", "chunks", "dimensions")},
        "gold": {
            "queries": len(gold),
            "positive": sum(bool(item["expected"]) for item in gold),
            "negative": sum(not item["expected"] for item in gold),
        },
        "parameters": {
            "keyword_min_score": args.keyword_threshold,
            "semantic_operating_threshold": args.semantic_threshold,
            "ranking_top_k": 5,
            "operating_top_k": 2,
            "chunk_size": retrieval.DEFAULT_CHUNK_SIZE,
            "chunk_overlap": retrieval.DEFAULT_CHUNK_OVERLAP,
        },
        "methods": {
            "keyword": {
                "ranking": keyword_metrics,
                "operating_point": operating_metrics(gold, keyword_operating),
            },
            "semantic": {
                "ranking": semantic_metrics,
                "operating_point": operating_metrics(gold, semantic_operating),
                "threshold_sweep": thresholds,
            },
        },
        "semantic_minus_keyword": {
            key: round(semantic_metrics[key] - keyword_metrics[key], 4)
            for key in ("recall_at_1", "recall_at_3", "recall_at_5", "mrr_at_5", "ndcg_at_5")
        },
        "resources": {
            "index_build_seconds": index_stats["build_seconds"],
            "computed_embeddings": index_stats["computed_embeddings"],
            "reused_embeddings": index_stats["reused_embeddings"],
            "query_embeddings": len(gold),
            "query_embedding_seconds": round(query_seconds, 3),
            "evaluation_seconds": round(time.monotonic() - started, 3),
        },
        "iris_writes": 0,
        "external_teacher_calls": 0,
        "production_rag_enabled": False,
        "limitations": [
            "Маленький ручной gold-set: результат не является общей production accuracy.",
            "Пороги исследованы на том же exploratory set и требуют отдельной проверки.",
            "Нет подтверждённых вредоносных цепочек: оценивается поиск статей, не вердикты.",
        ],
    }
    write_json(args.output, metrics)
    write_json(args.details, {"fingerprint": fingerprint, "results": details}, private=True)
    print(json.dumps({
        "keyword": keyword_metrics,
        "semantic": semantic_metrics,
        "delta": metrics["semantic_minus_keyword"],
        "output": str(args.output),
    }, ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    main()
