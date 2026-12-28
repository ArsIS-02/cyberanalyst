import json
import tempfile
import unittest
from pathlib import Path

import evaluate_wiki_retrieval as evaluation
import wiki_retrieval as retrieval


class FakeEmbedder:
    model = "fake-embed"

    def __init__(self):
        self.calls = 0

    def digest(self):
        return "fake-digest"

    def embed(self, texts, prefix="search_document"):
        self.calls += 1
        vectors = []
        for text in texts:
            low = text.lower()
            if "alpha" in low:
                vectors.append([1.0, 0.0])
            elif "beta" in low:
                vectors.append([0.0, 1.0])
            else:
                vectors.append([1.0, 1.0])
        return [retrieval.normalize(vector) for vector in vectors]


class WikiRetrievalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.wiki = self.root / "wiki"
        self.wiki.mkdir()
        (self.wiki / "alpha.md").write_text("# Alpha\nsecret alpha phrase", encoding="utf-8")
        (self.wiki / "beta.md").write_text("# Beta\nsecret beta phrase", encoding="utf-8")
        (self.wiki / "_index.md").write_text("do not index", encoding="utf-8")
        self.cache = self.root / "cache.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_index_semantic_search_and_private_text_free_cache(self):
        documents = retrieval.load_documents(self.wiki)
        embedder = FakeEmbedder()
        chunks, vectors, stats = retrieval.build_index(documents, embedder, self.cache)
        self.assertEqual(stats["computed_embeddings"], 2)
        self.assertEqual(stats["articles"], 2)
        results = retrieval.semantic_search(chunks, vectors, [1.0, 0.0])
        self.assertEqual(results[0]["article_id"], "alpha")
        cache_text = self.cache.read_text(encoding="utf-8")
        self.assertNotIn("secret alpha phrase", cache_text)
        self.assertNotIn("secret beta phrase", cache_text)
        self.assertEqual(oct(self.cache.stat().st_mode & 0o777), "0o600")

    def test_second_build_reuses_all_embeddings(self):
        documents = retrieval.load_documents(self.wiki)
        retrieval.build_index(documents, FakeEmbedder(), self.cache)
        embedder = FakeEmbedder()
        _chunks, _vectors, stats = retrieval.build_index(documents, embedder, self.cache)
        self.assertEqual(embedder.calls, 0)
        self.assertEqual(stats["computed_embeddings"], 0)
        self.assertEqual(stats["reused_embeddings"], 2)

    def test_chunk_hashes_and_pack_roundtrip(self):
        documents = {"article": "# Title\n" + "x" * 2500}
        chunks = retrieval.chunk_documents(documents, chunk_size=1000, overlap=100)
        self.assertGreater(len(chunks), 2)
        self.assertEqual(len({chunk["source_sha256"] for chunk in chunks}), 1)
        self.assertEqual(len({chunk["chunk_sha256"] for chunk in chunks}), len(chunks))
        vector = [0.1, -0.2, 0.3]
        packed = retrieval.pack_vector(vector)
        unpacked = retrieval.unpack_vector(packed, 3)
        for left, right in zip(vector, unpacked):
            self.assertAlmostEqual(left, right, places=6)

    def test_keyword_threshold_and_semantic_abstention(self):
        documents = retrieval.load_documents(self.wiki)
        self.assertEqual(retrieval.keyword_search(documents, "совсем unrelated words"), [])
        chunks, vectors, _stats = retrieval.build_index(documents, FakeEmbedder(), self.cache)
        self.assertEqual(retrieval.semantic_search(
            chunks, vectors, [1.0, 0.0], min_score=1.01), [])

    def test_ranking_and_operating_metrics(self):
        gold = [
            {"id": "P1", "expected": ["a"]},
            {"id": "P2", "expected": ["b"]},
            {"id": "N1", "expected": []},
        ]
        rankings = {
            "P1": [{"article_id": "a"}],
            "P2": [{"article_id": "x"}, {"article_id": "b"}],
            "N1": [],
        }
        metrics = evaluation.ranking_metrics(gold, rankings)
        self.assertEqual(metrics["recall_at_1"], 0.5)
        self.assertEqual(metrics["recall_at_3"], 1.0)
        self.assertEqual(metrics["mrr_at_5"], 0.75)
        operating = evaluation.operating_metrics(gold, rankings)
        self.assertEqual(operating["positive_recall"], 1.0)
        self.assertEqual(operating["negative_abstention_rate"], 1.0)


if __name__ == "__main__":
    unittest.main()
