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


class Coverage(unittest.TestCase):
    def test_preview_and_apply(self):
        import sys
        from unittest.mock import patch, call
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import bootstrap

        repo = dict(full_name="owner/name", archived=False, fork=False,
                    visibility="private", default_branch="main")
        for flags, paused in [([], False), (["--apply"], False), (["--apply"], True)]:
            with patch.object(sys, "argv", ["bootstrap.py", "owner/name", *flags]), \
                    patch.object(bootstrap, "api", side_effect=[repo, dict(enabled=True, paused=paused)]), \
                    patch.object(bootstrap, "actions_settings", return_value=bootstrap.actions_target([])), \
                    patch.object(bootstrap, "write") as write, patch("builtins.print"):
                if paused:
                    with patch("sys.stderr"), self.assertRaises(SystemExit):
                        bootstrap.main()
                else:
                    bootstrap.main()
                expected = [call("PUT", "repos/owner/name/" + name) for name in
                            ("vulnerability-alerts", "automated-security-fixes")] if flags else []
                self.assertEqual(write.call_args_list, expected)

    def test_updater_coverage(self):
        import sys
        from unittest.mock import patch
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import weekly

        config = dict(security_fixes=True, update_files={"renovate.json": "abc"})
        tree = dict(tree=[dict(type="blob", path="renovate.json", sha="abc")])
        active = dict(enabled=True, paused=False)

        def check(status, files):
            with patch.object(weekly.audit, "api", side_effect=[status, files]):
                return weekly.updater_issues("repos/o/r", config, "main")

        self.assertFalse(check(active, tree))
        for status in (None, dict(enabled=False, paused=False), dict(enabled=True, paused=True)):
            self.assertTrue(check(status, tree))
        for files in [None, dict(truncated=True), dict(tree=[])]:
            self.assertTrue(check(active, files))
        tree["tree"].append(dict(type="blob", path=".github/dependabot.yml", sha="def"))
        self.assertTrue(check(active, tree))
