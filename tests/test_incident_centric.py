# -*- coding: utf-8 -*-
"""Тесты P10: инцидент-центричная обработка (наблюдения, каскадное закрытие)."""
import unittest
from unittest.mock import patch

import triage


def alert_with_cases(aid, cids):
    return {"alert_id": aid, "alert_title": "Тест", "cases": cids}


class LinkedOpenCaseTests(unittest.TestCase):
    def test_open_case_found(self):
        with patch.object(triage, "iris_get", side_effect=[
                alert_with_cases(3249, [320]),
                {"case_id": 320, "state": {"state_name": "Open"}}]):
            self.assertEqual(triage.linked_open_case({"alert_id": 3249})[0], 320)

    def test_closed_case_ignored(self):
        with patch.object(triage, "iris_get", side_effect=[
                alert_with_cases(3249, [320]),
                {"case_id": 320, "state": {"state_name": "Closed"}}]):
            self.assertIsNone(triage.linked_open_case({"alert_id": 3249}))

    def test_no_links(self):
        with patch.object(triage, "iris_get", return_value=alert_with_cases(1, [])):
            self.assertIsNone(triage.linked_open_case({"alert_id": 1}))

    def test_api_error_returns_none(self):
        with patch.object(triage, "iris_get", side_effect=Exception("boom")):
            self.assertIsNone(triage.linked_open_case({"alert_id": 1}))


class CaseLinkedAlertsTests(unittest.TestCase):
    def test_open_only_and_skip_closed_merged(self):
        data = {"data": [
            {"alert_id": 1, "alert_status_id": 8},   # Escalated — закрыть
            {"alert_id": 2, "alert_status_id": 2},   # New — закрыть
            {"alert_id": 3, "alert_status_id": 6},   # Closed — пропустить
            {"alert_id": 4, "alert_status_id": 7},   # Merged — пропустить
        ]}
        with patch.object(triage, "iris_get", return_value=data):
            self.assertEqual(triage.case_linked_alerts(320), [1, 2])

    def test_api_error_returns_empty(self):
        with patch.object(triage, "iris_get", side_effect=Exception("boom")):
            self.assertEqual(triage.case_linked_alerts(320), [])


class ObserveLinkedAlertTests(unittest.TestCase):
    def _patches(self):
        calls = {"comments": [], "notes": [], "closed_alerts": [], "streams": []}
        state = {"drafted": [], "stream": {}}
        mocks = [
            patch.object(triage, "load_state", side_effect=lambda: state),
            patch.object(triage, "save_state", lambda st: None),
            patch.object(triage, "extract_facts", return_value="факты"),
            patch.object(triage, "storm_analysis", return_value=""),
            patch.object(triage, "untrusted_alert", return_value=[]),
            patch.object(triage, "injection_guard", return_value=[]),
            patch.object(triage, "sanitize_untrusted",
                         side_effect=lambda t, **kw: type("S", (), {"text": t, "prompt_block": lambda self: t})()),
            patch.object(triage, "trim_alert", return_value="{}"),
            patch.object(triage, "skills_search", return_value=""),
            patch.object(triage, "ollama_generate",
                         return_value="протокол наблюдения.\nКЛАССИФИКАЦИЯ: тестирование\nРЕШЕНИЕ: ЗАКРЫТЬ"),
            patch.object(triage, "parse_classification", return_value="тестирование"),
            patch.object(triage, "parse_decision", return_value=("close", "причина")),
            patch.object(triage, "iris_post_comment",
                         lambda aid, text: calls["comments"].append((aid, text))),
            patch.object(triage, "iris_post_case_note",
                         lambda cid, title, text: calls["notes"].append(cid)),
            patch.object(triage, "iris_close_alert",
                         lambda aid: calls["closed_alerts"].append(aid)),
            patch.object(triage, "iris_war_room_create", return_value=7),
            patch.object(triage, "iris_war_room_state", return_value="open"),
            patch.object(triage, "iris_post_stream",
                         lambda body, room_id=None: calls["streams"].append((body, room_id))),
            patch.object(triage, "log", lambda *a, **k: None),
        ]
        for m in mocks:
            m.start()
            self.addCleanup(m.stop)
        return calls

    def test_observation_publishes_and_never_closes(self):
        calls = self._patches()
        a = {"alert_id": 3249, "alert_title": "LNX - тест"}
        out = triage.observe_linked_alert(a, "kb", (320, {"case_id": 320}),
                                          admin_reply=None, dry_run=False)
        self.assertEqual(out, "наблюдение")
        self.assertEqual(len(calls["comments"]), 1)
        self.assertIn("инциденту #320", calls["comments"][0][1])
        self.assertEqual(calls["notes"], [320])
        self.assertEqual(calls["closed_alerts"], [])   # ключевое: не закрывает
        # сводка «открыта комната» — в штаб (room_id=None), наблюдение — в комнату 7
        self.assertEqual(len(calls["streams"]), 2)
        self.assertIsNone(calls["streams"][0][1])
        self.assertIn("открыта комната протокола №7", calls["streams"][0][0])
        self.assertEqual(calls["streams"][1][1], 7)
        self.assertIn("наблюдение", calls["streams"][1][0])

    def test_observation_dry_run_publishes_nothing(self):
        calls = self._patches()
        a = {"alert_id": 3249, "alert_title": "t"}
        out = triage.observe_linked_alert(a, "kb", (320, {}), dry_run=True)
        self.assertEqual(out, "наблюдение")
        self.assertEqual(calls["comments"], [])
        self.assertEqual(calls["streams"], [])


if __name__ == "__main__":
    unittest.main()
