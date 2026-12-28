import json
import tempfile
import unittest
from pathlib import Path

from audit import AuditLogger, read_events, verify_chain


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.jsonl"
        self.logger = AuditLogger(self.path, actor="test-agent")

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, action="alert.triaged", details=None):
        return self.logger.record(action, details or {"alert": 1}, duration_ms=12.3456)

    def test_valid_chain(self):
        self.add()
        self.add("alert.closed", {"alert": 2})
        result = verify_chain(self.path)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["events"], 2)
        events = read_events(self.path)
        self.assertEqual(events[0]["sequence"], 1)
        self.assertEqual(events[1]["prev_hash"], events[0]["event_hash"])
        self.assertEqual(events[1]["duration_ms"], 12.346)

    def test_content_tampering_detected(self):
        self.add()
        self.add(details={"alert": 2})
        events = read_events(self.path)
        events[0]["details"]["alert"] = 999
        self.path.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n")
        result = verify_chain(self.path)
        self.assertFalse(result["valid"])
        self.assertTrue(any("event_hash" in error for error in result["errors"]))

    def test_middle_record_deletion_detected(self):
        for number in range(3):
            self.add(details={"alert": number})
        events = read_events(self.path)
        del events[1]
        self.path.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n")
        result = verify_chain(self.path)
        self.assertFalse(result["valid"])
        self.assertTrue(any("prev_hash" in error for error in result["errors"]))

    def test_reordering_detected(self):
        self.add()
        self.add(details={"alert": 2})
        events = read_events(self.path)[::-1]
        self.path.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n")
        self.assertFalse(verify_chain(self.path)["valid"])

    def test_corrupt_json_detected(self):
        self.add()
        with self.path.open("a") as handle:
            handle.write('{"sequence":2')
        result = verify_chain(self.path)
        self.assertFalse(result["valid"])
        self.assertIn("повреждённая", result["errors"][0])

    def test_secrets_redacted_before_hashing(self):
        event = self.logger.record("test", {
            "token": "secret-token",
            "nested": {"Authorization": "Bearer abcdef123456789"},
            "text": "password=verysecret api_key: anothersecret",
            "key": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        })
        serialized = json.dumps(event)
        for secret in ("secret-token", "abcdef123456789", "verysecret", "anothersecret", "abc"):
            self.assertNotIn(secret, serialized)
        self.assertTrue(verify_chain(self.path)["valid"])

    def test_empty_action_rejected(self):
        with self.assertRaises(ValueError):
            self.logger.record("")

    def test_empty_journal_valid(self):
        self.path.touch()
        result = verify_chain(self.path)
        self.assertTrue(result["valid"])
        self.assertEqual(result["events"], 0)


if __name__ == "__main__":
    unittest.main()
