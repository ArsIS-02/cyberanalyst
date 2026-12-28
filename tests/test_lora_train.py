import json
import os
import tempfile
import unittest
from unittest.mock import patch

import lora_train


def record(alert_id=1000, score=8, reference="Эталонный вердикт.", verdict="Черновик."):
    return {
        "alert_id": alert_id,
        "input": {"title": "T", "severity": "Medium", "source": "Graylog",
                  "time": "2026-12-28T00:00:00", "verdict": verdict},
        "score": score,
        "reference": reference,
        "source_file": "dataset-2026-12-28.jsonl",
    }


class BuildPairsTests(unittest.TestCase):
    def test_valid_record_becomes_pair(self):
        pairs, skipped = lora_train.build_pairs([record()], min_score=5)
        self.assertEqual(len(pairs), 1)
        self.assertEqual(skipped, {"no_ref": 0, "low_score": 0, "no_id": 0})
        msgs = pairs[0]["messages"]
        self.assertEqual([m["role"] for m in msgs], ["system", "user", "assistant"])
        self.assertIn("Черновик.", msgs[1]["content"])
        self.assertEqual(msgs[2]["content"], "Эталонный вердикт.")

    def test_filters_low_score_and_missing_reference(self):
        rows = [record(alert_id=1, score=3),
                record(alert_id=2, score=9, reference=None),
                record(alert_id=None, score=9)]
        pairs, skipped = lora_train.build_pairs(rows, min_score=5)
        self.assertEqual(pairs, [])
        self.assertEqual(skipped, {"no_ref": 2, "low_score": 1, "no_id": 0})

    def test_score_boundary_is_inclusive(self):
        pairs, _ = lora_train.build_pairs([record(score=5)], min_score=5)
        self.assertEqual(len(pairs), 1)


class LeakGuardTests(unittest.TestCase):
    def test_private_hostname_detected(self):
        rows = [record(verdict="активность на secret-host-lab")]
        pairs, _ = lora_train.build_pairs(rows, min_score=5)
        with patch.object(lora_train.distill, "load_private_patterns",
                          return_value=({"secret-host-lab"}, set(), set())):
            leaks = lora_train.leak_guard(pairs)
        self.assertTrue(any("secret-host-lab" in l for l in leaks))

    def test_generic_admin_word_is_not_a_leak(self):
        rows = [record(reference="Known admin task ID-123, закрыть.")]
        pairs, _ = lora_train.build_pairs(rows, min_score=5)
        with patch.object(lora_train.distill, "load_private_patterns",
                          return_value=(set(), set(), {"admin"})):
            self.assertEqual(lora_train.leak_guard(pairs), [])

    def test_word_boundary_no_substring_match(self):
        # user «redos» не матчит хост «redosrp1» как подстроку,
        # но отдельное слово «redos» — настоящая утечка и должно ловиться
        rows = [record(verdict="хост redosrp1 (RPi) в сеансе redos")]
        pairs, _ = lora_train.build_pairs(rows, min_score=5)
        with patch.object(lora_train.distill, "load_private_patterns",
                          return_value=({"redosrp16"}, set(), {"redos"})):
            leaks = lora_train.leak_guard(pairs)
        self.assertEqual(leaks, ["user:redos (alert 1000)"])

    def test_clean_pairs_pass(self):
        pairs, _ = lora_train.build_pairs([record()], min_score=5)
        with patch.object(lora_train.distill, "load_private_patterns",
                          return_value=({"secret-host-lab"}, set(), set())):
            self.assertEqual(lora_train.leak_guard(pairs), [])


class SplitPairsTests(unittest.TestCase):
    def test_split_is_deterministic(self):
        pairs, _ = lora_train.build_pairs(
            [record(alert_id=i) for i in range(1, 21)], min_score=5)
        t1, e1 = lora_train.split_pairs(pairs, 0.2)
        t2, e2 = lora_train.split_pairs(pairs, 0.2)
        self.assertEqual([p["alert_id"] for p in t1], [p["alert_id"] for p in t2])
        self.assertEqual([p["alert_id"] for p in e1], [p["alert_id"] for p in e2])
        self.assertEqual(len(e1), 4)
        self.assertEqual(len(t1), 16)

    def test_small_dataset_goes_all_to_train(self):
        pairs, _ = lora_train.build_pairs(
            [record(alert_id=i) for i in range(1, 4)], min_score=5)
        train, eval_set = lora_train.split_pairs(pairs, 0.2)
        self.assertEqual(eval_set, [])
        self.assertEqual(len(train), 3)


class ConfigTests(unittest.TestCase):
    def test_cfg_int_fallbacks(self):
        self.assertEqual(lora_train.cfg_int({}, "X", 7), 7)
        self.assertEqual(lora_train.cfg_int({"X": "12"}, "X", 7), 12)
        self.assertEqual(lora_train.cfg_int({"X": "abc"}, "X", 7), 7)


class WriteJsonlTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "train.jsonl")
            lora_train.write_jsonl(path, [{"messages": [{"role": "user", "content": "x"}]}])
            rows = [json.loads(l) for l in open(path, encoding="utf-8")]
            self.assertEqual(rows[0]["messages"][0]["content"], "x")


if __name__ == "__main__":
    unittest.main()
