import unittest

from classification import (
    ALL_CLASSES,
    BLOCKED_ATTACK,
    FALSE_POSITIVE,
    REAL_INCIDENT,
    SUSPICIOUS,
    TRUE_POSITIVE,
    decision_guard,
    parse_classification,
)
from triage import parse_decision


class ClassificationTests(unittest.TestCase):
    def test_every_canonical_class_round_trips(self):
        for label in ALL_CLASSES:
            with self.subTest(label=label):
                self.assertEqual(parse_classification(f"КЛАССИФИКАЦИЯ: {label}"), label)

    def test_unknown_missing_and_duplicate_classes_fail_closed(self):
        self.assertIsNone(parse_classification("КЛАССИФИКАЦИЯ: всё хорошо"))
        self.assertIsNone(parse_classification("угроза: нет"))
        self.assertIsNone(parse_classification(
            f"КЛАССИФИКАЦИЯ: {FALSE_POSITIVE}\nКЛАССИФИКАЦИЯ: {REAL_INCIDENT}"))

    def test_close_is_limited_to_benign_classes(self):
        self.assertEqual(decision_guard("close", FALSE_POSITIVE), "")
        for label in (BLOCKED_ATTACK, SUSPICIOUS, TRUE_POSITIVE, REAL_INCIDENT, None):
            with self.subTest(label=label):
                self.assertTrue(decision_guard("close", label))

    def test_incident_marker_requires_real_incident_class(self):
        self.assertEqual(decision_guard("incident", REAL_INCIDENT), "")
        self.assertTrue(decision_guard("incident", TRUE_POSITIVE))
        self.assertTrue(decision_guard("incident", SUSPICIOUS))

    def test_escalation_is_always_safe(self):
        for label in ALL_CLASSES | {None}:
            with self.subTest(label=label):
                self.assertEqual(decision_guard("escalate", label), "")

    def test_decision_parser_supports_priority_incident(self):
        decision, reason = parse_decision(
            "КЛАССИФИКАЦИЯ: реальный инцидент\nРЕШЕНИЕ: ИНЦИДЕНТ — изменены данные")
        self.assertEqual(decision, "incident")
        self.assertEqual(reason, "изменены данные")


if __name__ == "__main__":
    unittest.main()
