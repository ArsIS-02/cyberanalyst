#!/usr/bin/env python3
"""Проверка соответствия канонических классов кодам резолюций IRIS."""
import json
import unittest
from unittest import mock

from classification import (
    BAD_CORRELATION, FALSE_POSITIVE, LEGITIMATE, OPERATIONAL, OUTDATED, TEST,
    parse_classification, resolution_for_class,
)
import triage


class ResolutionMappingTests(unittest.TestCase):
    def test_canonical_map(self):
        self.assertEqual(resolution_for_class(FALSE_POSITIVE), 1)
        self.assertEqual(resolution_for_class(BAD_CORRELATION), 1)
        self.assertEqual(resolution_for_class(OUTDATED), 4)
        for cls in (LEGITIMATE, OPERATIONAL, TEST):
            self.assertEqual(resolution_for_class(cls), 6)
        self.assertEqual(resolution_for_class(None), 6)
        self.assertEqual(resolution_for_class("неизвестный класс"), 6)

    def test_iris_close_alert_payload(self):
        captured = []

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=0):
            captured.append(json.loads(req.data.decode()))
            return FakeResp()

        with mock.patch.object(triage.urllib.request, "urlopen", side_effect=fake_urlopen):
            triage.iris_close_alert(101, resolution_id=1)
            triage.iris_close_alert(102)
        self.assertEqual(captured[0]["alert_status_id"], 6)
        self.assertEqual(captured[0]["alert_resolution_status_id"], 1)
        self.assertEqual(captured[1]["alert_resolution_status_id"], 6)

    def test_marker_parsed_by_canonical_parser(self):
        for label in (FALSE_POSITIVE, LEGITIMATE, OPERATIONAL, TEST, OUTDATED, BAD_CORRELATION):
            text = f"Человеческий вердикт без специальной разметки.\n\nКЛАССИФИКАЦИЯ: {label}"
            self.assertEqual(parse_classification(text), label)


if __name__ == "__main__":
    unittest.main()
