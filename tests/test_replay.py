import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from replay import ReplayRunner, compare_modes, load_jsonl, percentile
from audit import verify_chain


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "replay"
        self.out.mkdir()
        self.records = [self.record("GOLD-001", 1, rule="digest", threat=False),
                        self.record("GOLD-002", 2, rule=None, threat=True, ioc=True)]

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def record(gold_id, aid, rule, threat, ioc=False):
        return {
            "gold_id": gold_id, "source_alert_id": aid,
            "alert": {"alert_id": aid, "alert_title": "DIGEST", "alert_severity_id": 2,
                      "alert_status_id": 6, "alert_source_content": {"fields": {"dgstatus": "ok"}}},
            "expected": "эскалация" if threat else "закрыт", "threat": threat,
            "scored": True, "label_source": "test", "human_reply": None,
            "reference_verdict": "test", "baseline_rule_hit": rule,
            "baseline_ioc": ioc, "storm_evidence": "", "injection_flags": [],
        }

    def generate(self, _prompt):
        return json.dumps({
            "protocol": "Событие на test-host 192.0.2.10, штатное.",
            "classification": "легитимная активность",
            "threat": "нет — штатная активность.",
            "incident": "не регистрируется — воздействия на CIA нет.",
            "user_violation": "нет — системное событие.",
            "decision": "ЗАКРЫТЬ",
            "reason": "факты подтверждают штатность",
        }, ensure_ascii=False)

    def test_pipeline_and_model_only_with_no_network_writes(self):
        with patch("replay.triage.load_knowledge", return_value=""):
            pipeline = ReplayRunner("pipeline", self.records, self.out, self.generate).run()
            model = ReplayRunner("model_only", self.records, self.out, self.generate).run()
        self.assertEqual(pipeline["completed"], 2)
        self.assertEqual(model["completed"], 2)
        self.assertEqual(pipeline["outcomes"].get("закрыт"), 1)
        self.assertEqual(pipeline["confusion_matrix"]["false_negative_critical"], 0)
        self.assertEqual(pipeline["confusion_matrix"]["true_positive"], 1)
        self.assertTrue(verify_chain(self.out / "audit-pipeline.jsonl")["valid"])
        self.assertTrue(verify_chain(self.out / "audit-model_only.jsonl")["valid"])
        results = load_jsonl(self.out / "checkpoint-model_only.jsonl")
        self.assertNotIn("192.0.2.10", results[0]["model_output"])

    def test_resume_does_not_duplicate_checkpoint(self):
        with patch("replay.triage.load_knowledge", return_value=""):
            runner = ReplayRunner("pipeline", self.records, self.out, self.generate)
            runner.run(max_new=1)
            runner.run(max_new=1)
            runner.run(max_new=1)
        self.assertEqual(len(load_jsonl(self.out / "checkpoint-pipeline.jsonl")), 2)

    def test_incompatible_fingerprint_rejected(self):
        with patch("replay.triage.load_knowledge", return_value=""):
            ReplayRunner("pipeline", self.records[:1], self.out, self.generate,
                         fingerprint={"version": "one"}).run()
            with self.assertRaises(RuntimeError):
                ReplayRunner("pipeline", self.records, self.out, self.generate,
                             fingerprint={"version": "two"}).run()

    def test_generation_error_is_checkpointed_not_scored(self):
        def broken(_prompt):
            raise TimeoutError("timeout")
        with patch("replay.triage.load_knowledge", return_value=""):
            metrics = ReplayRunner("model_only", self.records[:1], self.out, broken).run()
        self.assertEqual(metrics["transport_or_processing_errors"], 1)
        self.assertEqual(metrics["scored"], 0)

    def test_comparison_and_percentiles(self):
        with patch("replay.triage.load_knowledge", return_value=""):
            ReplayRunner("pipeline", self.records, self.out, self.generate).run()
            ReplayRunner("model_only", self.records, self.out, self.generate).run()
        comparison = compare_modes(self.out)
        self.assertEqual(comparison["common_records"], 2)
        self.assertTrue(all(v["valid"] for v in comparison["audit"].values()))
        self.assertEqual(percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertIsNone(percentile([], 0.95))


if __name__ == "__main__":
    unittest.main()
