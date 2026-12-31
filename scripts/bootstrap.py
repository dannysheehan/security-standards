#!/usr/bin/env python3
"""Preview, install and verify the shared standard without replacing existing rules."""
import argparse
import json
from pathlib import Path
import re
import subprocess

from audit import api, pages

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "dannysheehan/security-standards"
PROFILES = ("general", "ansible", "python", "go")
RULE = "Shared repository security"


def checks(profile, public):
    return ["security / Policy", "security / Secret scan"] + (
        ["security / Dependency review"] if public else ["analysis / Static analysis"]) + (
        ["security / Go modules"] if profile == "go" else [])


def render(profile, sha, public, minute=17):
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or profile not in PROFILES:
        raise ValueError("Use a reviewed full commit SHA and supported profile")
    names = json.dumps(checks(profile, public))
    analysis = "" if public else f"""  analysis:
    if: github.event_name == 'pull_request' || github.event_name == 'push'
    uses: {SOURCE}/.github/workflows/static.yml@{sha}
"""
    return f"""---
name: Shared repository security
"on":
  pull_request:
  push:
    branches: [main, master]
  schedule:
    - cron: "{minute} 22 * * 0"
  workflow_dispatch:
permissions:
  contents: read
jobs:
{analysis}  security:
    if: github.event_name == 'pull_request' || github.event_name == 'push'
    uses: {SOURCE}/.github/workflows/baseline.yml@{sha}
    with:
      profile: {profile}
  audit:
    if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'
    uses: {SOURCE}/.github/workflows/audit.yml@{sha}
    with:
      required-checks: '{names}'
      require-pr: true
"""


def rules(names):
    return dict(name=RULE, target="branch", enforcement="active",
                conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                rules=[{"type": "deletion"}, {"type": "non_fast_forward"},
                       {"type": "pull_request", "parameters": {
                           "required_approving_review_count": 0, "require_code_owner_review": False,
                           "require_last_push_approval": False, "dismiss_stale_reviews_on_push": False,
                           "required_review_thread_resolution": False}},
                       {"type": "required_status_checks", "parameters": {
                           "strict_required_status_checks_policy": False,
                           "required_status_checks": [{"context": n, "integration_id": 15368} for n in names]}}])


def write(method, endpoint, payload=None):
    cmd = ["gh", "api", "--silent", "--method", method, endpoint]
    if payload is not None:
        cmd.extend(["--input", "-"])
    subprocess.run(cmd, input=json.dumps(payload) if payload is not None else None, text=True, check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("repo")
    p.add_argument("--profile", choices=PROFILES, default="general")
    p.add_argument("--write", type=Path, metavar="CHECKOUT")
    p.add_argument("--apply", action="store_true", help="enable public security features and Dependabot")
    p.add_argument("--enforce", type=int, metavar="PR", help="require verified check names from a passing PR")
    a = p.parse_args()
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", a.repo):
        p.error("Expected OWNER/NAME")
    root = "repos/" + a.repo
    repo = api(root)
    if repo["archived"] or repo["fork"]:
        p.error("Review archived repositories and forks separately")
    public = repo["visibility"] == "public"
    names = checks(a.profile, public)
    print(repo["full_name"], repo["default_branch"], repo["visibility"])
    print("Enable Dependabot alerts and automatic security PRs" + (" and public secret scanning, push protection and private reporting" if public else ""))
    print(json.dumps(rules(names), indent=2))
    if a.write:
        sha = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
        if api("repos/" + SOURCE + "/commits/" + sha)["sha"] != sha:
            p.error("Unpublished standard")
        path = a.write.resolve()/".github/workflows/security.yml"
        if not path.resolve().is_relative_to(a.write.resolve()):
            p.error("Workflow path leaves checkout")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x") as output:
            output.write(render(a.profile, sha, public))
    if a.apply:
        write("PUT", root+"/vulnerability-alerts")
        if public:
            write("PUT", root+"/private-vulnerability-reporting")
            write("PATCH", root, {"security_and_analysis": {key: {"status": "enabled"} for key in
                  ("secret_scanning", "secret_scanning_push_protection")}})
        write("PUT", root+"/automated-security-fixes")
        fixes = api(root+"/automated-security-fixes")
        if not fixes.get("enabled") or fixes.get("paused") is not False:
            p.error("Dependabot security updates are disabled, paused or unverified")
    if a.enforce is not None:
        pr = api(f"{root}/pulls/{a.enforce}")
        if pr["base"]["ref"] != repo["default_branch"] or pr["head"]["repo"]["id"] != repo["id"]:
            p.error("Require a same-repository PR targeting the default branch")
        passed = {c["name"] for c in api(root+"/commits/"+pr["head"]["sha"]+"/check-runs?per_page=100")["check_runs"]
                  if c["app"]["id"] == 15368 and c["conclusion"] == "success"}
        if not set(names) <= passed:
            p.error("Missing successful checks: " + str(sorted(set(names)-passed)))
        if any(r["name"] == RULE for r in pages(root+"/rulesets")):
            p.error("Existing baseline found. Review it without overwriting it.")
        write("POST", root+"/rulesets", rules(names))


if __name__ == "__main__":
    main()
