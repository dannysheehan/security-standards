import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import audit  # noqa: E402
import bootstrap  # noqa: E402
import weekly  # noqa: E402


class Actions(unittest.TestCase):
    def setUp(self):
        self.names = ["vendor/tool", "another/action"]
        self.target = audit.actions_target(self.names)
        self.root = "repos/owner/repo"

    def test_only_exact_repositories(self):
        for name in ("*", "owner/*", "owner/tool@main", "!owner/tool", "o/r/step", "o/..", "o/a,b"):
            with self.assertRaises(ValueError):
                audit.actions_target([name])
        self.assertEqual(self.target["selection"]["patterns_allowed"], ["another/action@*", "vendor/tool@*"])
        self.assertFalse(self.target["selection"]["verified_allowed"])

    @patch.object(audit, "api")
    def test_order_and_api_metadata(self, api):
        selection = copy.deepcopy(self.target["selection"])
        selection["patterns_allowed"].reverse()
        api.side_effect = [dict(self.target["policy"], selected_actions_url="url"),
                           self.target["token"], selection]
        self.assertEqual(audit.actions_settings(self.root), self.target)
        self.assertTrue(api.call_args.args[0].endswith("/selected-actions"))

    @patch.object(bootstrap, "write")
    @patch.object(bootstrap, "actions_settings")
    def test_apply_and_repeat(self, read, write):
        old = dict(policy=dict(enabled=True, allowed_actions="all", sha_pinning_required=False),
                   token=dict(default_workflow_permissions="write", can_approve_pull_request_reviews=True))
        read.side_effect = [old, self.target, self.target, self.target]
        bootstrap.apply_actions(self.root, old, self.target)
        self.assertEqual([c.args[2] for c in write.call_args_list],
                         [self.target[k] for k in ("token", "policy", "selection")])
        write.reset_mock()
        bootstrap.apply_actions(self.root, self.target, self.target)
        write.assert_not_called()

    @patch.object(bootstrap, "write")
    @patch.object(bootstrap, "actions_settings")
    def test_stricter_and_concurrent_changes(self, read, write):
        for old in [audit.actions_target([]), dict(policy=dict(enabled=False)),
                    dict(policy=dict(enabled=True, allowed_actions="local_only"))]:
            read.return_value = old
            with self.assertRaises(RuntimeError):
                bootstrap.apply_actions(self.root, old, self.target)
            with self.assertRaises(RuntimeError):
                bootstrap.apply_actions(self.root, self.target, self.target)
        write.assert_not_called()

    @patch.object(audit, "actions_settings")
    def test_drift(self, read):
        read.return_value = self.target
        issues = []
        weekly.actions_drift(self.root, self.names, issues)
        self.assertFalse(issues)
        for section, key, value in [
            ("selection", "patterns_allowed", ["vendor/*"]), ("selection", "verified_allowed", True),
            ("selection", "github_owned_allowed", False), ("policy", "sha_pinning_required", False),
            ("policy", "enabled", False), ("token", "default_workflow_permissions", "write"),
            ("token", "can_approve_pull_request_reviews", True),
        ]:
            read.return_value = copy.deepcopy(self.target)
            read.return_value[section][key] = value
            issues = []
            weekly.actions_drift(self.root, self.names, issues)
            self.assertTrue(issues)
        read.side_effect = RuntimeError()
        issues = []
        self.assertIsNone(weekly.actions_drift(self.root, self.names, issues))
        self.assertTrue(issues)
