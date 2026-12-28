import tempfile
import unittest
from pathlib import Path

import build_gold_set


class PrivacyTests(unittest.TestCase):
    def mapping(self):
        return {"hosts": {}, "ips": {}, "users": {}, "domains": {}}

    def test_home_directory_users_are_pseudonymized(self):
        mapping = self.mapping()
        result = build_gold_set.pseudonymize_text(
            "person-a /Users/person-a/Library /home/another-person/project", mapping)
        self.assertNotIn("/Users/person-a", result)
        self.assertNotIn("/home/another-person", result)
        pseudo = mapping["users"]["person-a"]
        self.assertRegex(pseudo, r"^USER-\d+$")
        self.assertIn(f"/Users/{pseudo}/Library", result)

    def test_existing_placeholder_and_shared_directory_are_preserved(self):
        result = build_gold_set.pseudonymize_text(
            "/Users/USER-7/Library /Users/Shared/file", self.mapping())
        self.assertIn("/Users/USER-7/Library", result)
        self.assertIn("/Users/Shared/file", result)

    def test_privacy_scan_detects_unclassified_home_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "artifact.txt"
            path.write_text("cmdline=/Users/RealPerson/tool", encoding="utf-8")
            findings = build_gold_set.privacy_scan(path)
        self.assertIn("home_path:unclassified", findings)


if __name__ == "__main__":
    unittest.main()
