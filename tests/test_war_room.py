# -*- coding: utf-8 -*-
"""Тесты этапа 2: war room на инцидент с протоколом наблюдений."""
import unittest
from unittest.mock import patch

import triage


class IncidentWarRoomTests(unittest.TestCase):
    def setUp(self):
        self.state = {"drafted": [], "stream": {}}
        self.created = []

        patchers = [
            patch.object(triage, "load_state", side_effect=lambda: self.state),
            patch.object(triage, "save_state",
                         side_effect=lambda st: setattr(self, "state", st)),
            patch.object(triage, "log", side_effect=lambda *a, **k: None),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def _patch_room_api(self, create_returns=7, state_returns="open"):
        p_create = patch.object(triage, "iris_war_room_create",
                                side_effect=lambda name, desc: self.created.append((name, desc)) or create_returns)
        p_state = patch.object(triage, "iris_war_room_state",
                               side_effect=lambda rid: state_returns)
        p_create.start()
        p_state.start()
        self.addCleanup(p_create.stop)
        self.addCleanup(p_state.stop)

    def test_room_created_once_and_cached(self):
        self._patch_room_api()
        r1 = triage.incident_war_room(320, "Инцидент: тест")
        r2 = triage.incident_war_room(320, "Инцидент: тест")
        self.assertEqual((r1, r2), (7, 7))
        self.assertEqual(len(self.created), 1)          # второй раз из кеша
        self.assertIn("Инцидент #320", self.created[0][0])
        self.assertIn("320", str(self.state["incident_rooms"]))

    def test_closed_room_replaced_by_new_one(self):
        self._patch_room_api(create_returns=9, state_returns="closed")
        r = triage.incident_war_room(320, "t")
        self.assertEqual(r, 9)
        self.assertEqual(len(self.created), 1)

    def test_create_failure_falls_back_to_hq(self):
        p = patch.object(triage, "iris_war_room_create",
                         side_effect=Exception("iris down"))
        p.start()
        self.addCleanup(p.stop)
        self.assertIsNone(triage.incident_war_room(320, "t"))
        self.assertNotIn("320", self.state.get("incident_rooms", {}))

    def test_create_false_uses_cache_only(self):
        p = patch.object(triage, "iris_war_room_create", return_value=7)
        p.start()
        self.addCleanup(p.stop)
        # кеша нет — комната не создаётся
        self.assertIsNone(triage.incident_war_room(320, "t", create=False))
        self.assertEqual(self.created, [])
        # кеш есть — возвращается без создания
        self.state["incident_rooms"] = {"320": {"id": 7, "name": "x"}}
        self.assertEqual(triage.incident_war_room(320, "t", create=False), 7)

    def test_disabled_mode_returns_none(self):
        with patch.object(triage, "WAR_ROOM_PER_INCIDENT", False):
            self.assertIsNone(triage.incident_war_room(320, "t"))


class StreamCaseVerdictTests(unittest.TestCase):
    def setUp(self):
        self.state = {"drafted": [], "stream": {}}
        self.posted = []
        patchers = [
            patch.object(triage, "load_state", side_effect=lambda: self.state),
            patch.object(triage, "save_state",
                         side_effect=lambda st: setattr(self, "state", st)),
            patch.object(triage, "iris_post_stream",
                         side_effect=lambda body, room_id=None:
                             self.posted.append((body, room_id))),
            patch.object(triage, "log", side_effect=lambda *a, **k: None),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def test_case_verdict_goes_to_room_and_hq(self):
        with patch.object(triage, "iris_war_room_create", return_value=7), \
             patch.object(triage, "iris_war_room_state", return_value="open"):
            triage.stream_case_verdict(320, "Инцидент: тест", "закрыт",
                                       reason="кодовая фраза")
        rooms = [r for (_, r) in self.posted]
        # сводка «открыта комната» + вердикт в комнату + вердикт в штаб
        self.assertIn(None, rooms)
        self.assertIn(7, rooms)
        verdict_bodies = [b for (b, r) in self.posted if r == 7]
        self.assertTrue(any("Инцидент #320" in b and "закрыт" in b
                            for b in verdict_bodies))

    def test_room_verdict_dedup_key_separate_from_hq(self):
        with patch.object(triage, "iris_war_room_create", return_value=7), \
             patch.object(triage, "iris_war_room_state", return_value="open"):
            triage.stream_case_verdict(320, "t", "эскалация", reason="r1")
            triage.stream_case_verdict(320, "t", "эскалация", reason="дубль")
        room_posts = [1 for (_, r) in self.posted if r == 7]
        self.assertEqual(len(room_posts), 1)   # дедуп сработал внутри комнаты

    def test_disabled_mode_posts_to_hq_only(self):
        with patch.object(triage, "WAR_ROOM_PER_INCIDENT", False):
            triage.stream_case_verdict(320, "t", "закрыт", reason="r")
        self.assertEqual(len(self.posted), 1)
        self.assertIsNone(self.posted[0][1])

    def test_create_failure_still_posts_to_hq(self):
        with patch.object(triage, "iris_war_room_create",
                          side_effect=Exception("down")), \
             patch.object(triage, "iris_war_room_state", return_value=None):
            triage.stream_case_verdict(320, "t", "закрыт", reason="r")
        self.assertEqual(len(self.posted), 1)
        self.assertIsNone(self.posted[0][1])


if __name__ == "__main__":
    unittest.main()
