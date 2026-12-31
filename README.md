# GitHub security standard

A shared baseline for personal repositories. Read [the standard](standards/baseline.md) before adopting it. Review the code at a signed commit and use its full SHA in each caller. Keep tokens read-only and never pass inherited secrets.

## Inventory

Use Python 3.10 or later and an authenticated GitHub CLI with read access. Keep reports outside version control. To inspect just one repository add `--repo OWNER/NAME`.

```zsh
umask 077
python3 scripts/audit.py > "$HOME/github-security.csv"
```

The inventory covers owned repositories including archived projects and private projects visible to the CLI. It reports effective rules, native feature flags, alert counts and static workflow indicators. Unknown results need investigation. File heuristics cannot establish complete runtime coverage. Nested workflows, Make targets, dynamic configuration and partial trees require review.

## New repositories

Choose template-general, template-ansible, template-python or template-go under the same owner. A template copies files once. GitHub does not copy protections. Preview repository settings from this checkout, then apply the approved settings. For an existing project without a caller, use `--write /path/to/checkout` on a review branch. The file is created exclusively. Keep repository-specific checks.

```zsh
python3 scripts/bootstrap.py OWNER/NAME --profile go
python3 scripts/bootstrap.py OWNER/NAME --profile go --apply
python3 scripts/bootstrap.py OWNER/NAME --profile go --enforce 123
```

Replace 123 with the first passing same-repository PR number. Verify the proposed checks and visibility first. The enforcement step creates an additive ruleset only after the named checks succeed. Existing rulesets are never replaced. For a private repository generated from a public template, regenerate the audit expectations without public dependency review before enforcing. For default branches containing slashes, verify branch audit API paths before rollout.

## Shared workflows

- `baseline.yml` checks caller workflows for least privilege, pinned actions, pinned job images and disabled checkout credential persistence. It also checks secrets, dependency changes on public PRs and profile-specific requirements.
- `audit.yml` exports the current GitHub SPDX dependency graph, its SHA-256 and the observed default-branch revision with 30-day retention. It compares required GitHub Actions contexts against active rulesets. GitHub may index commits asynchronously. The record is unsigned and does not establish exact build contents. No write permission or OIDC grant is required.
- Existing consumers with bespoke release permissions can reuse the audit independently. Keep local guards and required job names during migration. Validate the first export, download the artifact and run `sha256sum -c SHA256SUMS`.

## Maintenance

Review a standard change on a branch, run `actionlint` and `python3 -m unittest discover -s tests` with PyYAML installed and verify CI. Pilot an updated SHA on two consumers before a wider rollout. Roll back by reverting the caller pin in a PR. Review workflow identity and checks before changing branch controls. Never remove a working required check until its replacement passes.

Install the optional Codex skill by symlinking the reviewed `skills/github-security` folder under `~/.agents/skills/`. Review upgrades before updating that checkout.
