# -*- coding: utf-8 -*-
"""Тесты публикации коротких вердиктов в Stream оперативного штаба."""
import unittest
from unittest.mock import patch

import triage


def make_state():
    return {"drafted": [], "stream": {}}


class StreamVerdictTests(unittest.TestCase):
    def setUp(self):
        self.posted = []
        self.state = make_state()

        def fake_post(body):
            self.posted.append(body)

        patcher_post = patch.object(triage, "iris_post_stream", side_effect=fake_post)
        patcher_load = patch.object(triage, "load_state", side_effect=lambda: self.state)
        def fake_save(st):
            self.state = st
        patcher_save = patch.object(triage, "save_state", side_effect=fake_save)
        patcher_log = patch.object(triage, "log", side_effect=lambda *a, **k: None)
        self.addCleanup(patcher_post.stop)
        self.addCleanup(patcher_load.stop)
        self.addCleanup(patcher_save.stop)
        self.addCleanup(patcher_log.stop)
        patcher_post.start()
        patcher_load.start()
        patcher_save.start()
        patcher_log.start()

    def test_first_verdict_posts(self):
        triage.stream_verdict("a", 3126, "DIGEST - Утренний дайджест", "закрыт",
                              reason="whitelist-правило «digest»")
        self.assertEqual(len(self.posted), 1)
        body = self.posted[0]
        self.assertIn("Алерт #3126", body)
        self.assertIn("закрыт", body)
        self.assertIn("whitelist", body)
        self.assertIn("DIGEST", body)
        # state зафиксировал факт публикации
        self.assertIn("a:3126", self.state["stream"])

    def test_repost_within_window_suppressed(self):
        triage.stream_verdict("a", 3126, "t", "закрыт", reason="r")
        triage.stream_verdict("a", 3126, "t", "эскалация", reason="дубль")
        self.assertEqual(len(self.posted), 1)

    def test_repost_after_window_allowed(self):
        triage.stream_verdict("a", 3126, "t", "закрыт", reason="r")
        # имитируем истечение окна: откатываем метку назад
        key = "a:3126"
        self.state["stream"][key] -= triage.STREAM_REPOST_WINDOW + 1
        triage.stream_verdict("a", 3126, "t", "эскалация", reason="новый раунд")
        self.assertEqual(len(self.posted), 2)
        self.assertIn("эскалация", self.posted[1])

    def test_disabled_stream_posts_nothing(self):
        with patch.object(triage, "WAR_ROOM_STREAM", False):
            triage.stream_verdict("a", 1, "t", "закрыт", reason="r")
        self.assertEqual(self.posted, [])
        self.assertEqual(self.state["stream"], {})

    def test_case_kind_uses_incident_label(self):
        triage.stream_verdict("c", 50, "Инцидент: подозрительная активность",
                              "инцидент", event_class="реальный инцидент",
                              reason="приоритетный разбор")
        body = self.posted[0]
        self.assertIn("Инцидент #50", body)
        self.assertIn("Класс: реальный инцидент", body)

    def test_api_failure_does_not_raise_and_marks_nothing(self):
        with patch.object(triage, "iris_post_stream",
                          side_effect=Exception("boom")):
            triage.stream_verdict("a", 7, "t", "закрыт", reason="r")  # не должно падать
        self.assertEqual(self.posted, [])
        self.assertEqual(self.state["stream"], {})


if __name__ == "__main__":
    unittest.main()
