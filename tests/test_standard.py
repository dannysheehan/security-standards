import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bootstrap  # noqa: E402


class Standard(unittest.TestCase):
    def test_caller(self):
        for profile in bootstrap.PROFILES:
            caller = yaml.safe_load(bootstrap.render(profile, "a"*40, True))
            self.assertEqual(caller["on"]["push"]["branches"], ["main", "master"])
            self.assertEqual(caller["permissions"], {"contents": "read"})
            self.assertTrue(caller["jobs"]["security"]["uses"].endswith("@"+"a"*40))
        with self.assertRaises(ValueError):
            bootstrap.render("general", "main", True)
        self.assertNotIn("security / Dependency review", bootstrap.checks("general", False))

    def test_guard(self):
        steps = yaml.safe_load((ROOT/".github/workflows/baseline.yml").read_text())["jobs"]["policy"]["steps"]
        code = steps[-1]["run"].split("<<'PY'\n")[1].split("\nPY")[0]
        with tempfile.TemporaryDirectory() as d:
            target = Path(d)/".github/workflows/security.yml"
            target.parent.mkdir(parents=True)
            for value, ok in [(bootstrap.render("general", "a"*40, True), True),
                              ("permissions: write-all\njobs: {}", False),
                              ("permissions: {}\njobs: {lint: {uses: 'org/repo@main'}}", False),
                              ("permissions: {}\njobs: {lint: {steps: [{uses: 'actions/checkout@"+"a"*40+"'}]}}", False)]:
                target.write_text(value)
                proc = subprocess.run([sys.executable, "-I", "-c", code], cwd=d, env={"PROFILE":"general"}, capture_output=True)
                self.assertEqual(proc.returncode == 0, ok, proc.stderr)

    def test_default_branch(self):
        rule = bootstrap.rules(["guard"])
        self.assertEqual(rule["conditions"]["ref_name"]["include"], ["~DEFAULT_BRANCH"])
        self.assertEqual(rule["rules"][-1]["parameters"]["required_status_checks"][0]["integration_id"], 15368)

    def test_offline_analysis(self):
        sha = "b" * 40
        private = yaml.safe_load(bootstrap.render("python", sha, False))
        self.assertTrue(private["jobs"]["analysis"]["uses"].endswith("/static.yml@" + sha))
        self.assertIn("analysis / Static analysis", private["jobs"]["audit"]["with"]["required-checks"])
        self.assertNotIn("analysis", yaml.safe_load(bootstrap.render("python", sha, True))["jobs"])
        job = yaml.safe_load((ROOT / ".github/workflows/static.yml").read_text())
        self.assertEqual(job["permissions"], {"contents": "read"})
        steps = job["jobs"]["analyze"]["steps"]
        self.assertFalse(steps[0]["with"]["persist-credentials"])
        self.assertIn("sha256sum -c -", steps[1]["run"])
        code = steps[-1]["run"]
        for flag in ("--network none", "--no-ignores", "--offline", "--metrics=off",
                     "--disable-nosem", "--strict --error", "--cap-drop ALL", ":/scan:ro"):
            self.assertIn(flag, code)
        self.assertRegex(code, r"semgrep/semgrep:[0-9.]+@sha256:[a-f0-9]{64}\b")
        rules = yaml.safe_load(code.split("<<'RULES'\n")[1].split("\nRULES")[0])["rules"]
        self.assertEqual(len({rule["id"] for rule in rules}), 7)
        self.assertTrue(all(rule["severity"] == "ERROR" for rule in rules))
