import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import triage
from audit import AuditLogger, read_events
from classification import FALSE_POSITIVE, LEGITIMATE, REAL_INCIDENT, decision_guard
from structured_output import VERDICT_SCHEMA, json_to_draft, parse_verdict_json
from triage import parse_classification, parse_decision


def verdict_payload(classification=LEGITIMATE, decision="ЗАКРЫТЬ", **overrides):
    payload = {
        "protocol": "Событие на test-host 192.0.2.10, штатное.",
        "classification": classification,
        "threat": "нет — штатная активность.",
        "incident": "не регистрируется — воздействия на CIA нет.",
        "user_violation": "нет — системное событие.",
        "decision": decision,
        "reason": "факты подтверждают штатность",
    }
    payload.update(overrides)
    return payload


def verdict_json(**overrides):
    return json.dumps(verdict_payload(**overrides), ensure_ascii=False)


class StructuredOutputSchemaTests(unittest.TestCase):
    def test_valid_verdict_round_trips_to_canonical_draft(self):
        payload = verdict_payload()
        parsed = parse_verdict_json(json.dumps(payload, ensure_ascii=False))
        self.assertEqual(parsed, payload)
        draft = json_to_draft(parsed)
        self.assertEqual(parse_classification(draft), LEGITIMATE)
        decision, reason = parse_decision(draft)
        self.assertEqual(decision, "close")
        self.assertIn("штатное", reason)  # протокол до маркера — обоснование закрытия

    def test_incident_marker_keeps_reason(self):
        draft = json_to_draft(verdict_payload(
            classification=REAL_INCIDENT, decision="ИНЦИДЕНТ",
            reason="нарушена целостность данных"))
        decision, reason = parse_decision(draft)
        self.assertEqual(decision, "incident")
        self.assertEqual(reason, "нарушена целостность данных")
        self.assertEqual(decision_guard("incident", REAL_INCIDENT), "")

    def test_escalation_marker_keeps_reason(self):
        draft = json_to_draft(verdict_payload(decision="ЭСКАЛАЦИЯ", reason="проверить всплеск"))
        decision, reason = parse_decision(draft)
        self.assertEqual((decision, reason), ("escalate", "проверить всплеск"))

    def test_schema_additional_properties_false(self):
        self.assertFalse(VERDICT_SCHEMA.get("additionalProperties", True))

    def test_non_json_and_non_object_fail_closed(self):
        for raw in ("", "not json at all", "[1, 2]", '"строка"',
                    "null", "42", '{"protocol": "x"}'):
            with self.subTest(raw=raw):
                self.assertIsNone(parse_verdict_json(raw))
        self.assertIsNone(parse_verdict_json(None))

    def test_unknown_extra_field_rejected(self):
        payload = verdict_payload()
        payload["extra"] = "surprise"
        self.assertIsNone(parse_verdict_json(json.dumps(payload, ensure_ascii=False)))

    def test_missing_field_rejected(self):
        payload = verdict_payload()
        del payload["reason"]
        self.assertIsNone(parse_verdict_json(json.dumps(payload, ensure_ascii=False)))

    def test_wrong_enum_values_rejected(self):
        bad = [
            verdict_payload(classification="всё хорошо"),
            verdict_payload(classification=FALSE_POSITIVE, decision="ПОДУМАТЬ"),
        ]
        for payload in bad:
            with self.subTest(payload=payload):
                self.assertIsNone(parse_verdict_json(
                    json.dumps(payload, ensure_ascii=False)))

    def test_non_string_and_length_limits_rejected(self):
        self.assertIsNone(parse_verdict_json(
            json.dumps(verdict_payload(threat=42), ensure_ascii=False)))
        self.assertIsNone(parse_verdict_json(
            json.dumps(verdict_payload(protocol="x" * 4001), ensure_ascii=False)))
        self.assertIsNone(parse_verdict_json(
            json.dumps(verdict_payload(threat=""), ensure_ascii=False)))

    def test_json_wrapped_in_markdown_is_rejected(self):
        raw = "```json\n" + verdict_json() + "\n```"
        self.assertIsNone(parse_verdict_json(raw))


class GenerateVerdictRepairTests(unittest.TestCase):
    def test_valid_first_pass_no_repair(self):
        with patch.object(triage, "ollama_generate", return_value=verdict_json()) as gen:
            draft = triage.generate_verdict("prompt")
        self.assertEqual(gen.call_count, 1)
        self.assertIn("КЛАССИФИКАЦИЯ:", draft)

    def test_invalid_then_valid_uses_single_repair_pass(self):
        with patch.object(triage, "ollama_generate",
                          side_effect=["мусор без JSON", verdict_json()]) as gen:
            draft = triage.generate_verdict("prompt")
        self.assertEqual(gen.call_count, 2)
        self.assertIn("РЕШЕНИЕ: ЗАКРЫТЬ", draft)

    def test_double_invalid_returns_none(self):
        with patch.object(triage, "ollama_generate", return_value="мусор без JSON") as gen:
            self.assertIsNone(triage.generate_verdict("prompt"))
        self.assertEqual(gen.call_count, 2)

    def test_ollama_request_carries_verdict_schema(self):
        captured = {}

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return json.dumps({"response": verdict_json()}).encode()

        def fake_urlopen(req, timeout=0):
            captured["body"] = json.loads(req.data.decode())
            return FakeResponse()

        with patch("urllib.request.urlopen", fake_urlopen):
            triage.ollama_generate("prompt")
        self.assertEqual(captured["body"]["format"], VERDICT_SCHEMA)


class StructuredOutputIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.audit_path = root / "audit.jsonl"
        self.patches = [
            patch.object(triage, "AUDIT", AuditLogger(self.audit_path, actor="test")),
            patch.object(triage, "HISTORY_DIR", str(root / "history")),
            patch.object(triage, "AUTO_CLOSE", True),
            patch.object(triage, "CLOSE_ON_MODEL_VERDICT", True),
            patch.object(triage, "RULES", []),
            patch.object(triage, "storm_analysis", lambda _a: ""),
            patch.object(triage, "skills_search", lambda *_args, **_kwargs: ""),
            patch.object(triage, "iris_post_comment", lambda *_args: None),
            patch.object(triage, "iris_close_alert", lambda *_args: None),
            patch.object(triage, "iris_post_case_note", lambda *_args: None),
            patch.object(triage, "iris_close_case", lambda *_args: None),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.tmp.cleanup()

    @staticmethod
    def alert():
        return {
            "alert_id": 101,
            "alert_title": "DIGEST - Утренний дайджест",
            "alert_severity_id": 2,
            "alert_status_id": 6,
            "alert_source_content": {"fields": {"message": "dgstatus: ok",
                                                "dgstatus": "ok"}},
        }

    def test_valid_json_closes_benign_alert(self):
        with patch.object(triage, "ollama_generate", return_value=verdict_json()), \
             patch.object(triage, "iris_close_alert") as close:
            outcome = triage.process_alert(self.alert(), "", dry_run=False, force=True)
        self.assertEqual(outcome, "закрыт")
        close.assert_called_once()

    def test_invalid_json_twice_escalates_alert(self):
        with patch.object(triage, "ollama_generate", return_value="мусор"), \
             patch.object(triage, "iris_close_alert") as close:
            outcome = triage.process_alert(self.alert(), "", dry_run=False, force=True)
        self.assertEqual(outcome, "эскалация")
        close.assert_not_called()
        event = read_events(self.audit_path)[0]
        self.assertIsNone(event["details"]["classification"])

    def test_valid_json_incident_path_for_case(self):
        case = {
            "case_id": 56, "case_name": "confirmed incident", "severity_id": 4,
            "state": {"state_name": "Open"},
            "case_description": "Evidence of unauthorized data modification.",
        }
        with patch.object(triage, "iris_get", return_value=case), \
             patch.object(triage, "ollama_generate",
                          return_value=verdict_json(
                              classification=REAL_INCIDENT, decision="ИНЦИДЕНТ",
                              reason="нарушена целостность данных")), \
             patch.object(triage, "iris_close_case") as close, \
             patch.object(triage, "iris_post_case_note") as post:
            outcome = triage.process_case(case, "", dry_run=False)
        self.assertEqual(outcome, "инцидент")
        close.assert_not_called()
        self.assertIn("Кейс НЕ закрыт", post.call_args.args[2])


if __name__ == "__main__":
    unittest.main()
