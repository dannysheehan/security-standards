import json
import unittest
from pathlib import Path


class UpdatePolicy(unittest.TestCase):
    def test_shared_preset(self):
        policy = json.loads((Path(__file__).resolve().parents[1] / "renovate.json").read_text())
        self.assertFalse(policy["automerge"])
        self.assertFalse(policy["vulnerabilityAlerts"]["enabled"])
        self.assertEqual(policy["minimumReleaseAge"], "7 days")
        self.assertEqual(policy["internalChecksFilter"], "strict")
        self.assertEqual(policy["minimumReleaseAgeBehaviour"], "timestamp-required")
        self.assertIn("helpers:pinGitHubActionDigests", policy["extends"])
        groups = [r for r in policy["packageRules"] if r.get("groupName")]
        self.assertIn(["github-actions"], [r["matchManagers"] for r in groups])
        for rule in groups:
            self.assertEqual(set(rule["matchUpdateTypes"]), {"minor", "patch"})
            self.assertEqual(len(rule["matchManagers"]), 1)
        self.assertEqual(policy["packageRules"][-1], {"matchUpdateTypes": ["major"], "groupName": None})
