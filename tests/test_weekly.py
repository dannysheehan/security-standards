import datetime as dt
import json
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
    @patch.object(weekly, "dependency_prs", side_effect=RuntimeError)
    def test_inventory(self, prs, api, counts):
        config = dict(owner="owner", exclude=["ignored"], repositories={"gone": {}})
        repos = [dict(owner={"login": owner}, name=name, archived=archived,
                      full_name=f"{owner}/{name}", default_branch="main", visibility="private")
                 for owner, name, archived in [("owner", "new", False), ("owner", "Ignored", False),
                                               ("other", "unrelated", False), ("owner", "old", True)]]
        results = weekly.compare(config, repos, self.now)
        self.assertEqual([r["name"] for r in results], ["gone", "new"])
        self.assertIn("New or unregistered repository", results[1]["issues"])
        self.assertEqual(api.call_count, 1)
        prs.assert_called_once_with("owner", "new")
        self.assertIn("Dependency PR inventory unavailable", results[1]["issues"])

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

    @patch.object(weekly.audit.subprocess, "run")
    def test_disabled_vs_unreadable(self, call):
        call.return_value.returncode = 1
        for message, expected in [(b"Code scanning is not enabled", "disabled"),
                                  (b"Secret scanning is disabled", "disabled"),
                                  (b"Forbidden", "unknown")]:
            call.return_value.stderr = message
            self.assertEqual(weekly.audit.alert_counts("root", "code-scanning"), expected)

    @patch.object(weekly.audit, "api")
    def test_secret_check_identity_and_head(self, api):
        check = dict(name="security / Secret scan", id=1, app=dict(id=15368),
                     head_sha="abc", conclusion="success")
        expected = dict(checks={check["name"]: 15368})
        for change in [{}, dict(app=dict(id=9)), dict(head_sha="old"), dict(conclusion="skipped")]:
            api.return_value = dict(check_runs=[dict(check, **change)])
            issues = []
            weekly.ci_scans("root", expected, "abc", issues)
            self.assertEqual(bool(issues), bool(change))

    @patch.object(weekly.subprocess, "run")
    def test_confirmed_empty(self, run):
        run.return_value.returncode = 1
        for message, expected in [(b"gh: Git Repository is empty. (HTTP 409)", True),
                                  (b"conflict (HTTP 409)", False), (b"timeout", False)]:
            run.return_value.stderr = message
            self.assertEqual(weekly.confirmed_empty("root"), expected)

    def test_coverage(self):
        alerts = {"dependabot": "0", "secret-scanning": "disabled", "code-scanning": "disabled"}
        expected = dict(visibility="private")
        row = dict(name="example", alerts=alerts, ci_secret_scan={"Secret scan": "success"},
                   ci_static_analysis={})
        self.assertEqual(weekly.coverage(row, "private", expected), "private")
        self.assertIn("CI static analysis not registered",
                      str(weekly.coverage_summary([dict(row, coverage="private")])))
        for visibility, baseline in [("public", dict(visibility="public")), ("private", {}),
                                     ("private", dict(visibility="public"))]:
            self.assertEqual(weekly.coverage(row, visibility, baseline), "review")
        for change in [dict(alerts=dict(alerts, dependabot="disabled")),
                       dict(alerts=dict(alerts, **{"code-scanning": "unknown"})),
                       dict(scan_issues=["pending"]), dict(ci_secret_scan={}), dict(alerts={})]:
            self.assertEqual(weekly.coverage(dict(row, **change), "private", expected), "review")
        empty = dict(alerts=alerts, audit="awaiting first branch")
        self.assertEqual(weekly.coverage(empty, "private", dict(expected, empty=True)), "empty")

    @patch.object(weekly, "bot_health", return_value={})
    @patch.object(weekly, "updater_issues", return_value=[])
    @patch.object(weekly, "audit_health", return_value=("ok", []))
    @patch.object(weekly.audit, "alert_counts")
    @patch.object(weekly.audit, "api")
    def test_private_scans(self, api, counts, *_):
        expected = dict(visibility="private", checks={"Secret scan": 1, "analysis / Static analysis": 1})
        repo = dict(name="project", full_name="owner/project", archived=False,
                    visibility="private", default_branch="main")
        counts.side_effect = lambda root, kind: "1 high=1" if kind == "dependabot" else "disabled"
        runs = [dict(name=name, app=dict(id=1), id=1, head_sha="abc", conclusion="success")
                for name in expected["checks"]]
        checks = [dict(context=r["name"], integration_id=1) for r in runs]

        def inspect():
            api.side_effect = [dict(protected=True, commit=dict(sha="abc")), dict(check_runs=runs),
                               [dict(type="required_status_checks", parameters=dict(required_status_checks=checks))]]
            row = weekly.inspect(repo, expected, self.now)
            self.assertIn("dependabot alerts 1 high=1", row["issues"])
            return weekly.coverage(row, "private", expected)

        self.assertEqual(inspect(), "private")
        for change in [dict(app=dict(id=2)), dict(head_sha="stale"), dict(conclusion="failure"),
                       dict(conclusion=None)]:
            original = runs[1]
            runs[1] = dict(original, **change)
            self.assertEqual(inspect(), "review")
            runs[1] = original
        checks.pop()
        self.assertEqual(inspect(), "review")
        runs.pop()
        self.assertEqual(inspect(), "review")

    @patch.object(weekly.audit, "api")
    def test_dashboard(self, api):
        config = dict(update_files={"renovate.json": "abc"})
        dashboard = dict(title="Dependency Dashboard", number=3, updated_at="2030-01-09",
                         user=dict(login="renovate[bot]"))
        for items in [[dashboard], [], None, [dict(dashboard, pull_request={})],
                      [dict(dashboard, user=dict(login="other"))]]:
            api.return_value = items
            issues = []
            weekly.bot_health("root", config, self.now, issues)
            self.assertEqual(bool(issues), items != [dashboard])

    @patch.object(weekly.audit, "api")
    def test_dependabot_latest_per_job(self, api):
        job = "uv in /."
        run = dict(id=2, name=job + " - Update #3", path="dynamic/dependabot/dependabot-updates",
                   actor=dict(login="dependabot[bot]"), created_at="2030-01-09T00:00:00Z",
                   conclusion="success")
        for change in [{}, dict(path="other"), dict(actor=None), dict(conclusion="failure"),
                       dict(created_at="2029-12-01T00:00:00Z"), dict(name="other")]:
            api.return_value = dict(workflow_runs=[dict(run, **change)])
            issues = []
            weekly.bot_health("root", dict(dependabot_jobs=[job]), self.now, issues)
            self.assertEqual(bool(issues), bool(change))


class DependencyReview(unittest.TestCase):
    @patch.object(weekly.subprocess, "run")
    def test_pages_and_authors(self, run):
        def page(number, kind, login):
            commit = dict(oid="abc", statusCheckRollup=None)
            pr = dict(number=number, title="Upgrade", isDraft=False, mergeStateStatus="UNKNOWN",
                      author=dict(__typename=kind, login=login), commits=dict(nodes=[dict(commit=commit)]))
            return dict(data=dict(repository=dict(pullRequests=dict(nodes=[pr]))))

        run.return_value.returncode = 0
        run.return_value.stdout = json.dumps([page(1, "User", "renovate"), page(2, "Bot", "renovate"),
                                              page(3, "Bot", "dependabot"), page(4, "Bot", "other")])
        prs = weekly.dependency_prs("owner", "project")
        self.assertEqual([p["number"] for p in prs], [2, 3])
        self.assertIn("--paginate", run.call_args.args[0])
        self.assertEqual(weekly.triage(prs[0]), "Waiting or blocked")
        run.return_value.stdout = '[{"errors":[{}]}]'
        with self.assertRaises(ValueError):
            weekly.dependency_prs("owner", "project")

    def test_triage(self):
        pr = dict(number=3, title="Bump tool from 9.1 to 10.0", merge="CLEAN", draft=False, status="SUCCESS")
        self.assertIn("major", weekly.triage(pr))
        self.assertIn("major", weekly.triage(dict(pr, title="Update tool to v12.x")))
        self.assertIn("Passing", weekly.triage(dict(pr, title="Bump tool from 10.0 to 10.1")))
        for change in [dict(merge="BLOCKED"), dict(status="PENDING"), dict(draft=True)]:
            self.assertIn("Waiting", weekly.triage(dict(pr, **change)))
        for change in [dict(merge="DIRTY"), dict(status="FAILURE")]:
            self.assertEqual(weekly.triage(dict(pr, **change)), "Investigate")

    def test_summary(self):
        pr = dict(number=7, title="Update [link](https://example.com)", merge="CLEAN",
                  draft=False, status="SUCCESS")
        rows = [dict(name="project", alerts=dict(dependabot="1 high=1"), dependency_prs=[pr]),
                dict(name="missing")]
        report = " ".join(weekly.dependency_summary("owner", rows))
        self.assertIn("1 high=1", report)
        self.assertIn("project/pull/7", report)
        self.assertNotIn("[link](", report)
        self.assertIn("inventory unavailable", report)
