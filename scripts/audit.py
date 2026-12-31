#!/usr/bin/env python3
"""Report GitHub settings and tracked controls. No repository writes."""
import argparse
import base64
import concurrent.futures
import csv
import json
import re
import subprocess
import sys
from pathlib import PurePosixPath
from urllib.parse import quote


def api(path, optional=False):
    result = subprocess.run(["gh", "api", path], capture_output=True)
    if result.returncode:
        if optional:
            return None
        raise RuntimeError("GitHub API request failed for " + path.split("?")[0])
    return json.loads(result.stdout)


def pages(path):
    page = 1
    while True:
        rows = api(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        yield from rows
        if len(rows) < 100:
            return
        page += 1


def alert_counts(root, kind):
    proc = subprocess.run(["gh", "api", "--paginate", "--slurp",
                           f"{root}/{kind}/alerts?state=open&per_page=100"], capture_output=True)
    if proc.returncode:
        if b"disabled" in proc.stderr.lower() or b"scanning is not enabled" in proc.stderr.lower():
            return "disabled"
        return "unknown"
    counts = [x.get("security_advisory", {}).get("severity", "")
              for page in json.loads(proc.stdout) for x in page]
    return str(len(counts)) + "".join(
        f" {s}={counts.count(s)}" for s in ("critical", "high", "medium", "low") if s in counts
    )


def audit(repo):
    root = "repos/" + repo["full_name"]
    settings = (api(root, True) or repo).get("security_and_analysis") or {}
    branch = quote(repo["default_branch"], safe="")
    head = api(f"{root}/branches/{branch}", True)
    sha = head["commit"]["sha"] if head else ""
    tree = api(f"{root}/git/trees/{sha}?recursive=1", True) if sha else None
    files = {f["path"]: f["sha"] for f in (tree or {}).get("tree", []) if f["type"] == "blob"}
    modules = [p for p in files if PurePosixPath(p).name == "go.mod" and "vendor" not in p.split("/")]
    def read(path):
        blob = api(f"{root}/git/blobs/{files[path]}", True)
        if not blob or blob.get("encoding") != "base64":
            return ""
        return base64.b64decode(blob["content"]).decode(errors="replace")
    workflows = [p for p in files if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", p)]
    texts = [read(p) for p in workflows]
    joined = "\n".join(texts)
    refs = re.findall(r"""(?m)^\s*(?:-\s*)?uses:\s*['"]?([^\s'"]+)""", joined)
    unpinned = [r for r in refs if not r.startswith("./") and not re.search(
        r"@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$", r)]
    rules = api(f"{root}/rules/branches/{branch}", True)
    checks = set((head or {}).get("protection", {}).get("required_status_checks", {}).get("contexts", []))
    for rule in rules or []:
        checks.update(c["context"] for c in rule.get("parameters", {}).get("required_status_checks", []))
    def status(key):
        return (settings.get(key) or {}).get("status", "unknown")
    if modules and "Makefile" in files and "make " in joined:
        joined += "\n" + read("Makefile")
    go_versions = set()
    for p in modules:
        go_versions.update(re.findall(r"(?m)^go\s+([0-9.]+)", read(p)))
    return dict(repo=repo["name"], visibility=repo["visibility"], archived=repo["archived"],
                fork=repo["fork"], branch=repo["default_branch"], commit=sha[:12],
                language=repo.get("language") or "-", protected=head["protected"] if head else "unknown",
                checks=", ".join(sorted(checks)) or ("unknown" if rules is None else "-"),
                dependabot=alert_counts(root, "dependabot"),
                scanning=status("secret_scanning"), push=status("secret_scanning_push_protection"),
                secret_alerts=alert_counts(root, "secret-scanning") if status("secret_scanning") == "enabled" else "unknown",
                tree="partial" if not tree or tree.get("truncated") or not all(texts) else "ok",
                workflows=len(workflows), unpinned_uses=len(unpinned),
                standard="dannysheehan/security-standards/.github/workflows/" in joined,
                sbom="dependency-graph/sbom" in joined or "security-standards/.github/workflows/audit.yml@" in joined,
                policy="SECURITY.md" in files or ".github/SECURITY.md" in files,
                go_modules=len(modules), go_versions=",".join(sorted(go_versions)),
                go_missing_sum=sum(p[:-3]+"sum" not in files for p in modules),
                go_verify="go mod verify" in joined, go_vuln="govulncheck" in joined)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", help="one owner/name instead of all owned repositories")
    args = p.parse_args()
    repos = [api("repos/"+args.repo)] if args.repo else list(pages("user/repos?affiliation=owner"))
    if not repos:
        sys.exit("No repositories visible")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(audit, repos))
    writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
    writer.writeheader()
    for row in rows:
        writer.writerow({k: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@")) and v != "-" else v
                         for k, v in row.items()})


if __name__ == "__main__":
    main()
