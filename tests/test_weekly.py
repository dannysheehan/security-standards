import datetime as dt
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import weekly  # noqa: E402


class Weekly(unittest.TestCase):
    now = dt.datetime(2030, 1, 10, tzinfo=dt.timezone.utc)

    def test_protection_drift(self):
        check = dict(context="lint", integration_id=15368)
        expected = dict(checks={"lint": 15368}, reviews=1)
        rules = [dict(type="deletion"), dict(type="non_fast_forward"),
                 dict(type="pull_request", parameters=dict(required_approving_review_count=1)),
                 dict(type="required_status_checks", parameters=dict(required_status_checks=[check]))]
        self.assertFalse(weekly.drift(expected, rules))
        check["integration_id"] = None
        self.assertIn("Missing or wrong app for lint", weekly.drift(expected, rules))
        self.assertTrue(weekly.drift(expected, None))
        self.assertIn("Missing rule deletion", weekly.drift(expected, rules[1:]))
        rules[2]["parameters"]["required_approving_review_count"] = 0
        self.assertIn("Review count reduced", weekly.drift(expected, rules))

    @patch.object(weekly.audit, "alert_counts", return_value="0")
    @patch.object(weekly.audit, "api", return_value=None)
    def test_inventory(self, api, counts):
        config = dict(owner="owner", exclude=["ignored"], repositories={"gone": {}})
        repos = [dict(owner={"login": owner}, name=name, archived=archived,
                      full_name=f"{owner}/{name}", default_branch="main", visibility="private")
                 for owner, name, archived in [("owner", "new", False), ("owner", "Ignored", False),
                                               ("other", "unrelated", False), ("owner", "old", True)]]
        results = weekly.compare(config, repos, self.now)
        self.assertEqual([r["name"] for r in results], ["gone", "new"])
        self.assertIn("New or unregistered repository", results[1]["issues"])
        self.assertEqual(api.call_count, 1)

    def test_scheduled_audit(self):
        run = dict(created_at="2030-01-09T00:00:00Z", head_sha="abc", id=42, conclusion="success")
        artifact = dict(name="sbom-abc-1", expired=False, size_in_bytes=30)

        def problems():
            responses = [dict(state="active"), dict(workflow_runs=[run]), dict(artifacts=[artifact])]
            with patch.object(weekly.audit, "api", side_effect=responses) as get:
                result = weekly.audit_health("repos/o/r", {"workflow": "audit.yml"}, "main", self.now)
                self.assertIn("event=schedule", get.call_args_list[1].args[0])
                return result[1]

        self.assertFalse(problems())
        artifact["expired"] = True
        self.assertIn("Matching SBOM artifact missing", problems())
        run.update(created_at="2029-12-15T00:00:00Z", conclusion="failure")
        self.assertEqual(problems(), ["Scheduled audit overdue", "Latest scheduled audit failure"])

    def test_first_schedule_and_missed_week(self):
        def problems(runs, due):
            with patch.object(weekly.audit, "api", side_effect=[
                    dict(state="active"), dict(workflow_runs=runs), dict(artifacts=[])]):
                return weekly.audit_health("repos/o/r", {"workflow": "audit.yml"},
                                           "main", self.now, due)[1]

        self.assertFalse(problems([], "2030-01-11T00:00:00+00:00"))
        self.assertTrue(problems([], "2030-01-09T00:00:00+00:00"))
        stale = dict(created_at="2030-01-02T22:00:00Z", head_sha="abc", id=1, conclusion="success")
        self.assertIn("Scheduled audit overdue", problems([stale], "2030-01-03T00:00:00+00:00"))
