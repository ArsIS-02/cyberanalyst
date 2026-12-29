#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты teacher_journal.py — протокол сессий обучения у Учителя."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import teacher_journal as tj


def make_record(alert_id, title, score, issues="замечание", reference="эталон"):
    return {
        "alert_id": alert_id,
        "pseudo_input": {"title": title},
        "teacher": json.dumps({"score": score, "issues": issues,
                               "reference_verdict": reference}),
    }


def write_dataset(path, records):
    with open(path, "w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


class WriteSessionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.distill = os.path.join(self.tmp.name, "distill")
        self.learnings = os.path.join(self.tmp.name, "learnings")
        os.makedirs(self.distill)
        os.makedirs(self.learnings)

    def tearDown(self):
        self.tmp.cleanup()

    def _dataset(self, date, records):
        name = f"dataset-{date}.jsonl"
        write_dataset(os.path.join(self.distill, name), records)
        return name

    def test_write_session_sections_and_stats(self):
        self._dataset("2026-12-29", [
            make_record(3234, "Правило A", 3, "противоречие"),
            make_record(3228, "Правило B", 6),
            make_record(3236, "Правило C", 10, "без замечаний"),
        ])
        out, summ = tj.write_session(self.distill, self.learnings)
        self.assertTrue(out.endswith("2026-12-29-teacher-session.md"))
        self.assertEqual(summ["records"], 3)
        self.assertAlmostEqual(summ["avg"], (3 + 6 + 10) / 3)
        text = open(out).read()
        self.assertIn("teacher-session: date=2026-12-29 records=3 avg=6.33", text)
        self.assertIn("## Уроки (score ≤ 5)", text)
        self.assertIn("алерт 3234", text)
        self.assertIn("противоречие", text)          # issues низкой оценки
        self.assertIn("## Эталонные разборы (score ≥ 8)", text)
        self.assertIn("алерт 3236", text)
        self.assertNotIn("алерт 3228 — Правило B (score 6)", text)

    def test_idempotent_rewrite(self):
        self._dataset("2026-12-29", [make_record(1, "A", 4)])
        out1, _ = tj.write_session(self.distill, self.learnings)
        first = open(out1).read()
        out2, _ = tj.write_session(self.distill, self.learnings)
        self.assertEqual(out1, out2)
        self.assertEqual(first, open(out2).read())

    def test_trend_to_previous_session(self):
        self._dataset("2026-12-28", [make_record(1, "A", 8),
                                     make_record(2, "B", 10)])
        tj.write_session(self.distill, self.learnings,
                         "dataset-2026-12-28.jsonl")
        self._dataset("2026-12-29", [make_record(3, "C", 4)])
        out, _ = tj.write_session(self.distill, self.learnings,
                                  "dataset-2026-12-29.jsonl")
        text = open(out).read()
        self.assertIn("2026-12-28, avg 9.00", text)
        self.assertIn("↓", text)

    def test_latest_dataset_picks_newest(self):
        self._dataset("2026-12-28", [make_record(1, "A", 5)])
        self._dataset("2026-12-29", [make_record(2, "B", 7)])
        self.assertEqual(tj.latest_dataset(self.distill),
                         "dataset-2026-12-29.jsonl")

    def test_empty_dataset_raises(self):
        name = self._dataset("2026-12-29", [])
        with self.assertRaises(RuntimeError):
            tj.write_session(self.distill, self.learnings, name)


class StatusTest(unittest.TestCase):
    def test_status_lists_sessions(self):
        with tempfile.TemporaryDirectory() as d:
            for date, rec, avg in (("2026-12-28", 5, 7.5),
                                   ("2026-12-29", 8, 6.0)):
                with open(os.path.join(
                        d, f"{date}-teacher-session.md"), "w") as f:
                    f.write(f"<!-- teacher-session: date={date} "
                            f"records={rec} avg={avg} -->\n")
            sessions = tj.status(d)
            self.assertEqual(sessions, [("2026-12-28", 5, 7.5),
                                        ("2026-12-29", 8, 6.0)])


if __name__ == "__main__":
    unittest.main()
