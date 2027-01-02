#!/usr/bin/env python3
"""Compare current GitHub controls with a reviewed, private JSON baseline."""
import argparse
import concurrent.futures
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import audit


def required_checks(rules):
    return {(c["context"], c.get("integration_id")) for rule in rules
            for c in rule.get("parameters", {}).get("required_status_checks", [])}


def drift(expected, rules):
    if rules is None:
        return ["Rules unavailable"]
    issues = []
    types = {rule["type"] for rule in rules}
    for kind in sorted({"pull_request", "deletion", "non_fast_forward"} - types):
        issues.append("Missing rule " + kind)
    checks = required_checks(rules)
    if not checks:
        issues.append("No required checks in active rulesets")
    for name, app in expected.get("checks", {}).items():
        if (name, app) not in checks:
            issues.append("Missing or wrong app for " + name)
    for rule in rules:
        if rule["type"] == "pull_request":
            params = rule["parameters"]
            if params.get("required_approving_review_count", 0) < expected.get("reviews", 0):
                issues.append("Review count reduced")
    for kind in sorted(set(expected.get("rules", [])) - types):
        issues.append("Lost " + kind)
    return issues


def audit_health(root, expected, branch, now, first_due=None):
    path = expected.get("workflow")
    if not path:
        return "unregistered", ["Register the weekly audit"]
    endpoint = root + "/actions/workflows/" + quote(path, safe="")
    workflow = audit.api(endpoint, True)
    if not workflow or workflow.get("state") != "active":
        return "unavailable", ["Audit disabled, missing or unreadable"]
    query = endpoint + "/runs?event=schedule&branch=" + branch + "&per_page=10"
    result = audit.api(query, True)
    if result is None:
        return "unknown", ["Scheduled runs unreadable"]
    runs = result["workflow_runs"]
    due = None
    if first_due:
        first = dt.datetime.fromisoformat(first_due)
        if now >= first:
            week = dt.timedelta(days=7)
            due = first + ((now - first) // week) * week
        elif not runs:
            return "awaiting first schedule", []
    if not runs:
        return "none", ["No scheduled audit yet"]
    run = runs[0]
    status = run["conclusion"] or run["status"]
    issues = []
    when = dt.datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    if now - when > dt.timedelta(days=8) or (due and when < due - dt.timedelta(days=1)):
        issues.append("Scheduled audit overdue")
    if status != "success":
        issues.append("Latest scheduled audit " + status)
    else:
        artifacts = audit.api(root + "/actions/runs/" + str(run["id"]) + "/artifacts", True)
        prefix = "sbom-" + run["head_sha"] + "-"
        if artifacts is None:
            issues.append("Artifact list unreadable")
        elif not any(a["name"].startswith(prefix) and not a["expired"] and a["size_in_bytes"] > 0
                     for a in artifacts["artifacts"]):
            issues.append("Matching SBOM artifact missing")
    return str(run["id"]), issues


def updater_issues(root, expected, sha):
    issues = []
    if expected.get("security_fixes"):
        fixes = audit.api(root + "/automated-security-fixes", True)
        if not fixes or not {"enabled", "paused"} <= fixes.keys():
            issues.append("Dependabot security update status unknown")
        elif not fixes["enabled"]:
            issues.append("Dependabot security updates disabled")
        elif fixes["paused"]:
            issues.append("Dependabot security updates paused")
    if expected.get("update_files"):
        tree = audit.api(root + "/git/trees/" + sha + "?recursive=1", True)
        if not tree or tree.get("truncated"):
            issues.append("Updater configuration inventory incomplete")
        else:
            pattern = r"(?:\.github/)?\.?renovate(?:rc)?(?:\.jsonc?)?|\.github/dependabot\.ya?ml"
            actual = {item["path"]: item["sha"] for item in tree["tree"]
                      if item["type"] == "blob" and re.fullmatch(pattern, item["path"])}
            if actual != expected["update_files"]:
                issues.append("Updater configuration added, removed or changed since review")
    return issues


def bot_health(root, expected, now, issues):
    evidence = {}
    files = expected.get("update_files", {})
    if any("renovate" in path for path in files):
        items = audit.api(root + "/issues?state=open&creator=renovate%5Bbot%5D&per_page=100", True)
        if items is None:
            issues.append("Renovate dashboard unreadable")
            return evidence
        for item in items:
            if item["user"]["login"] != "renovate[bot]" or "pull_request" in item:
                continue
            if re.search(r"config(uration)? (warning|error)|action required", item["title"], re.I):
                issues.append("Renovate configuration needs attention")
            if item["title"] == "Dependency Dashboard":
                evidence["dashboard"] = dict(number=item["number"], updated_at=item["updated_at"])
        if "dashboard" not in evidence:
            issues.append("Renovate dashboard missing, verify app access")
    if expected.get("dependabot_jobs"):
        data = audit.api(root + "/actions/runs?event=dynamic&per_page=100", True)
        if data is None:
            issues.append("Dependabot runs unreadable")
            return evidence
        for job in expected["dependabot_jobs"]:
            matches = [r for r in data["workflow_runs"]
                       if r["path"] == "dynamic/dependabot/dependabot-updates"
                       and (r.get("actor") or {}).get("login") == "dependabot[bot]"
                       and r["name"].startswith(job + " - Update #")]
            if not matches:
                issues.append("No matching Dependabot run for " + job)
                continue
            latest = max(matches, key=lambda r: (r["created_at"], r["id"]))
            evidence[job] = {k: latest[k] for k in ("created_at", "id", "conclusion")}
            when = dt.datetime.fromisoformat(latest["created_at"].replace("Z", "+00:00"))
            if now - when > dt.timedelta(days=8):
                issues.append("Dependabot run overdue for " + job)
            if latest["conclusion"] != "success":
                issues.append("Dependabot run failed or pending for " + job)
    return evidence


def ci_scans(root, expected, sha, issues):
    results = {"Secret scan": {}, "Static analysis": {}}
    data = audit.api(root + "/commits/" + sha + "/check-runs?filter=latest&per_page=100", True)
    for name, app in expected.get("checks", {}).items():
        kind = name.split(" / ")[-1]
        if kind not in results:
            continue
        runs = [r for r in (data or {}).get("check_runs", [])
                if r["name"] == name and app and (r.get("app") or {}).get("id") == app
                and r["head_sha"] == sha]
        latest = max(runs, key=lambda r: r["id"], default={})
        status = latest.get("conclusion") or "pending or unavailable"
        results[kind][name] = status
        if status != "success":
            issues.append("Current CI " + name + " " + status)
    if not results["Secret scan"]:
        issues.append("No CI secret scan registered")
    return results


def confirmed_empty(root):
    response = subprocess.run(["gh", "api", root + "/commits?per_page=1"], capture_output=True)
    return (response.returncode != 0 and b"HTTP 409" in response.stderr
            and b"git repository is empty" in response.stderr.lower())


def coverage(row, visibility, expected):
    alerts = row.get("alerts")
    if not alerts:
        return "review"
    if ("unknown" in alerts.values() or alerts["dependabot"] == "disabled"
            or row.get("scan_issues")):
        return "review"
    if row.get("audit") == "awaiting first branch":
        return "empty" if visibility == expected.get("visibility") == "private" else "review"
    if "disabled" not in alerts.values():
        return "available"
    if visibility != "private" or expected.get("visibility") != visibility:
        return "review"
    if not row.get("ci_secret_scan") or expected.get("languages") or expected.get("empty"):
        return "review"
    return "private"


def coverage_summary(rows):
    lines = []
    for key, title in [("review", "Scanner coverage needing review"),
                       ("private", "Expected private scanner limitations"),
                       ("empty", "Empty repositories awaiting setup")]:
        group = [r for r in rows if r["coverage"] == key]
        if not group:
            continue
        lines.extend([f"## {title} ({len(group)})", ""])
        for row in group:
            details = [k + " " + v for k, v in row.get("alerts", {}).items()
                       if v in ("disabled", "unknown")]
            if not row.get("alerts"):
                details.append("alert inventory unavailable")
            if "ci_secret_scan" in row:
                for field, label in [("ci_secret_scan", "CI secret scan"),
                                     ("ci_static_analysis", "CI static analysis")]:
                    details.append(label + " " + (", ".join(row[field].values()) or "not registered"))
            lines.append("- " + row["name"] + " — " + (", ".join(details) or "see findings below"))
        lines.append("")
    if lines:
        lines.extend(["Disabled sources have no alert count. CI checks cover one commit and "
                      "do not replace native scanning or push protection.", ""])
    return lines


def actions_drift(root, expected, issues):
    try:
        target = audit.actions_target(expected)
        current = audit.actions_settings(root)
    except (RuntimeError, ValueError, TypeError):
        issues.append("Actions permissions or approved publisher list unreadable")
        return None
    if current["token"] != target["token"]:
        issues.append("Actions default token or PR approval setting changed")
    if current["policy"].get("enabled") is not True:
        issues.append("Actions disabled or status unknown")
    if current["policy"].get("sha_pinning_required") is not True:
        issues.append("Actions full SHA enforcement missing")
    if current.get("selection") != target["selection"]:
        issues.append("Actions publisher restrictions differ from reviewed list")
    return current


def inspect(repo, expected, now, first_due=None):
    name = repo["name"]
    root = "repos/" + repo["full_name"]
    issues = []
    if expected is None:
        issues.append("New or unregistered repository")
        expected = {}
    if repo["archived"]:
        return dict(name=name, issues=issues + ["Archived since baseline"])
    if repo["visibility"] != expected.get("visibility", repo["visibility"]):
        issues.append("Visibility changed")
    branch = quote(repo["default_branch"], safe="")
    if expected.get("branch", repo["default_branch"]) != repo["default_branch"]:
        issues.append("Default branch changed")
    head = audit.api(root + "/branches/" + branch, True)
    if not head and not expected.get("empty"):
        issues.append("Default branch missing or unreadable")
    elif head and not head["protected"]:
        issues.append("Branch unprotected")
    if head and expected.get("empty"):
        issues.append("First branch created, bootstrap required")
    alerts = {"dependabot": audit.alert_counts(root, "dependabot")}
    public = repo["visibility"] == "public"
    scan_issues = []
    if public:
        cfg = (audit.api(root, True) or {}).get("security_and_analysis") or {}
        for key in ("secret_scanning", "secret_scanning_push_protection"):
            if (cfg.get(key) or {}).get("status") != "enabled":
                scan_issues.append(key + " disabled or unknown")
        if not (audit.api(root + "/private-vulnerability-reporting", True) or {}).get("enabled"):
            issues.append("Private reporting disabled or unknown")
    for kind in ("secret-scanning", "code-scanning"):
        alerts[kind] = audit.alert_counts(root, kind)
    for kind, count in alerts.items():
        if count != "0" and (public or count == "unknown" or kind == "dependabot" or count[0].isdigit()):
            issues.append(kind + " alerts " + count)
    result = dict(name=name, issues=issues, alerts=alerts, scan_issues=scan_issues)
    if "action_repositories" in expected:
        result["actions"] = actions_drift(root, expected["action_repositories"], issues)
    elif "visibility" in expected:
        issues.append("Actions publisher baseline missing")
    if not head:
        if expected.get("empty"):
            if repo.get("size") != 0 or not confirmed_empty(root):
                issues.append("Expected empty repository needs review")
            else:
                result["audit"] = "awaiting first branch"
        if "audit" not in result:
            scan_issues.append("Cannot verify scans without a readable default branch")
        issues.extend(scan_issues)
        return result
    result["updater"] = bot_health(root, expected, now, issues)
    if not public:
        scans = ci_scans(root, expected, head["commit"]["sha"], scan_issues)
        result["ci_secret_scan"] = scans["Secret scan"]
        result["ci_static_analysis"] = scans["Static analysis"]
    issues.extend(updater_issues(root, expected, head["commit"]["sha"]))
    rules = audit.api(root + "/rules/branches/" + branch, True)
    issues.extend(drift(expected, rules))
    if not public:
        required = required_checks(rules or [])
        for name in (*scans["Secret scan"], *scans["Static analysis"]):
            if (name, expected["checks"][name]) not in required:
                scan_issues.append("CI scan enforcement unverified for " + name)
    if expected.get("classic"):
        classic = audit.api(root + "/branches/" + branch + "/protection", True)
        if not classic:
            issues.append("Classic protection missing or unreadable")
        elif classic_controls(classic) != expected["classic"]:
            issues.append("Classic protection changed")
    result["audit"], problems = audit_health(root, expected, branch, now, first_due)
    issues.extend(problems)
    if expected.get("languages"):
        analyses = audit.api(root + "/code-scanning/analyses?ref=refs/heads/" + branch + "&per_page=100", True)
        active = {a["category"].split(":")[-1] for a in analyses or []
                  if a["tool"]["name"] == "CodeQL" and not a["error"]
                  and a["commit_sha"] == head["commit"]["sha"]}
        for language in sorted(set(expected["languages"]) - active):
            scan_issues.append("Current CodeQL analysis missing or pending for " + language)
    issues.extend(scan_issues)
    return result


def classic_controls(data):
    checks = data.get("required_status_checks") or {}
    reviews = data.get("required_pull_request_reviews")
    return dict(strict=checks.get("strict"), checks={c["context"]: c.get("app_id")
                for c in checks.get("checks", [])}, reviews=reviews and reviews.get("required_approving_review_count"),
                **{key: (data.get(key) or {}).get("enabled") for key in
                   ("allow_force_pushes", "allow_deletions", "enforce_admins")})


def dependency_prs(owner, name):
    """Read all open bot PRs and the aggregate status of each latest commit."""
    query = """
    query($owner:String!, $repo:String!, $endCursor:String) {
      repository(owner:$owner, name:$repo) {
        pullRequests(states:OPEN, first:50, after:$endCursor) {
          pageInfo { hasNextPage endCursor }
          nodes {
            number title author { __typename login } isDraft mergeStateStatus
            commits(last:1) { nodes { commit { oid statusCheckRollup { state } } } }
          }
        }
      }
    }"""
    result = subprocess.run(
        ["gh", "api", "graphql", "--paginate", "--slurp", "-f", "query=" + query,
         "-f", "owner=" + owner, "-f", "repo=" + name], capture_output=True)
    if result.returncode:
        raise RuntimeError("Dependency PR query failed")
    pages = json.loads(result.stdout)
    if not pages:
        raise ValueError("No PR response")
    pulls = []
    for page in pages:
        if page.get("errors"):
            raise ValueError("Partial PR response")
        for pr in page["data"]["repository"]["pullRequests"]["nodes"]:
            author = pr["author"] or {}
            if author.get("__typename") != "Bot" or author["login"] not in ("renovate", "dependabot"):
                continue
            commit = pr["commits"]["nodes"][0]["commit"]
            pulls.append(dict(number=int(pr["number"]), title=pr["title"], bot=author["login"],
                              sha=commit["oid"], status=(commit["statusCheckRollup"] or {}).get("state"),
                              merge=pr["mergeStateStatus"], draft=pr["isDraft"]))
    return pulls


def triage(pr):
    if pr["status"] in ("FAILURE", "ERROR") or pr["merge"] in ("DIRTY", "UNSTABLE"):
        return "Investigate"
    if pr["status"] != "SUCCESS" or pr["merge"] != "CLEAN" or pr["draft"]:
        return "Waiting or blocked"
    # Titles give hints only. A grouped PR can contain several different upgrades.
    versions = re.search(r"\bfrom v?(\d+)[.\w-]* to v?(\d+)\b", pr["title"], re.I)
    if (versions and int(versions[2]) > int(versions[1])) or re.search(
            r"\bto v?\d+\.x\b|\bmajor\b", pr["title"], re.I):
        return "Plan a possible major upgrade"
    return "Passing checks, review the diff"


def dependency_summary(owner, rows):
    lines = ["## Dependency review", ""]
    for row in rows:
        count = row.get("alerts", {}).get("dependabot", "")
        if re.match(r"^[1-9]", count):
            lines.append(f"- [{row['name']} alerts](https://github.com/{owner}/{row['name']}/security/dependabot) — {count}")
    groups = {}
    for row in rows:
        name = row["name"]
        if row.get("dependency_prs") is None:
            lines.append(f"- {name} — dependency PR inventory unavailable")
            continue
        for pr in row["dependency_prs"]:
            title = re.sub(r"([^\w .,:/-])", r"\\\1", " ".join(pr["title"].split()))
            number = pr["number"]
            link = f"[{name} #{number}](https://github.com/{owner}/{name}/pull/{number})"
            status = pr["status"] or "no checks"
            groups.setdefault(triage(pr), []).append(f"- {link} — {title} ({status}, {pr['merge']})")
    lines.extend(["", f"Open Renovate and Dependabot PRs found — {sum(map(len, groups.values()))}.",
                  "Major upgrade hints use titles only. Check the diff and release notes before merging.", ""])
    for category in ("Investigate", "Waiting or blocked", "Plan a possible major upgrade",
                     "Passing checks, review the diff"):
        if category in groups:
            lines.extend(["### " + category, "", *groups[category], ""])
    return lines


def compare(config, repos, now):
    owner = config["owner"].lower()
    excluded = {n.lower() for n in config.get("exclude", [])}
    baseline = config["repositories"]
    visible = {r["name"]: r for r in repos if r["owner"]["login"].lower() == owner
               and r["name"].lower() not in excluded}
    names = sorted({n for n in baseline if n.lower() not in excluded}
                   | {n for n, r in visible.items() if not r["archived"]})

    def one(name):
        if name not in visible:
            return dict(name=name, coverage="review", issues=["Missing, renamed or access lost"])
        try:
            row = inspect(visible[name], baseline.get(name), now, config.get("first_due"))
        except (RuntimeError, ValueError, KeyError, TypeError, OSError):
            row = dict(name=name, issues=["Incomplete API response, investigate"])
        row["coverage"] = coverage(row, visible[name]["visibility"], baseline.get(name, {}))
        if row["coverage"] == "review" and not row["issues"]:
            row["issues"].append("Review scanner coverage")
        try:
            row["dependency_prs"] = dependency_prs(owner, name)
        except (RuntimeError, ValueError, KeyError, TypeError, OSError, IndexError):
            row["issues"].append("Dependency PR inventory unavailable")
        return row

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(one, names))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    config = json.loads(args.baseline.read_text())
    if not config["repositories"] or audit.api("user")["login"].lower() != config["owner"].lower():
        sys.exit("Check the approved baseline and authenticated account")
    repos = list(audit.pages("user/repos?affiliation=owner"))
    if not repos:
        sys.exit("Empty repository listing")
    now = dt.datetime.now(dt.timezone.utc)
    rows = compare(config, repos, now)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.output.stat().st_mode & 0o077:
        sys.exit("Report directory must be private")
    folder = args.output / now.strftime("%Y%m%dT%H%M%SZ")
    folder.mkdir(mode=0o700)
    (folder / "inventory.json").write_text(json.dumps(rows, indent=2) + "\n")
    flagged = [r for r in rows if r["issues"]]
    waiting = sum(r.get("audit") == "awaiting first schedule" for r in rows)
    empty = sum(r.get("audit") == "awaiting first branch" for r in rows)
    gaps = sum(r["coverage"] == "review" for r in rows)
    lines = ["# Weekly GitHub review", "", now.isoformat(), "",
             f"{len(rows)} repositories reviewed, repositories needing attention — {len(flagged)}.", "",
             f"{waiting} awaiting the first weekly run, {empty} awaiting an initial branch.",
             f"Scanner coverage needs review in {gaps} repositories.",
             "The scheduled audit check verifies artifact metadata only.", ""]
    lines.extend(dependency_summary(config["owner"], rows))
    lines.extend(coverage_summary(rows))
    for row in flagged:
        lines.extend(["## " + row["name"], ""])
        lines.extend("- " + issue for issue in row["issues"])
        if re.fullmatch(r"\d+", row.get("audit", "")):
            lines.append(f"- [Audit run](https://github.com/{config['owner']}/{row['name']}/actions/runs/{row['audit']})")
        lines.append("")
    (folder / "report.md").write_text("\n".join(lines))
    print(folder / "report.md")


if __name__ == "__main__":
    main()
