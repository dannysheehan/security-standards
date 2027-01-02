# GitHub security standard

A shared baseline for personal repositories. Read [the standard](standards/baseline.md) before adopting it. Review the code at a signed commit and use its full SHA in each caller. Keep tokens read-only and never pass inherited secrets.

New to dependency updates? Start with [A practical introduction to Renovate](standards/renovate.md) for a weekly review checklist and a worked example.

Use the [Mend Renovate administration guide](standards/mend-renovate.md) to understand the hosted service, check a new repository or troubleshoot a missing PR.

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

### Actions permissions

Review the default branch, nested actions, reusable workflows and pending
changes before applying settings. Bootstrap proposes read-only default tokens,
disables Actions PR creation and approval, and requires full action SHAs.
It selects GitHub-authored actions and disables blanket verified-creator
access. Same-owner access follows GitHub’s repository policy.

For a public caller repeat `--allow-action OWNER/REPO` for each reviewed
third-party action repository in both preview and apply. Omission means
no third-party entries. The tool does not discover dependencies for you.
GitHub applies the custom patterns to public repositories. Review private
dependencies separately. Existing disabled, local-only or differing selected
policies require separate review. The API uses separate writes for the mode
and the list. If verification fails, inspect the live list before retrying.
Run an audit and exercise the permitted actions in CI after the change.

## Shared workflows

- `baseline.yml` checks caller workflows for least privilege, pinned actions, pinned job images and disabled checkout credential persistence. It also checks secrets, dependency changes on public PRs and profile-specific requirements.
- `audit.yml` exports the current GitHub SPDX dependency graph, its SHA-256 and the observed default-branch revision with 30-day retention. It compares required GitHub Actions contexts against active rulesets. GitHub may index commits asynchronously. The record is unsigned and does not establish exact build contents. No write permission or OIDC grant is required.
- Existing consumers with bespoke release permissions can reuse the audit independently. Keep local guards and required job names during migration. Validate the first export, download the artifact and run `sha256sum -c SHA256SUMS`.

## Maintenance

Review a standard change on a branch, run `actionlint` and `python3 -m unittest discover -s tests` with PyYAML installed and verify CI. Pilot an updated SHA on two consumers before a wider rollout. Roll back by reverting the caller pin in a PR. Review workflow identity and checks before changing branch controls. Never remove a working required check until its replacement passes.

Install the optional Codex skill by symlinking the reviewed `skills/github-security` folder under `~/.agents/skills/`. Review upgrades before updating that checkout.

## Weekly account report

Run the reporter from a reviewed copy of this repository with the GitHub CLI
signed in as the account owner. It uses the current CLI identity for reads.
Do not give a repository workflow an account-wide token. Keep the baseline
and reports in a private directory outside all checkouts.

```zsh
umask 077
python3 -B scripts/weekly.py "$HOME/github-review/baseline.json" "$HOME/github-review/reports"
```

The dependency review section lists open Dependabot alerts and groups open
Renovate and Dependabot PRs by the latest commit checks and merge status.
Address failures and conflicts first. Review waiting and blocked PRs separately.
A title can suggest a major upgrade, but grouped changes and unconventional
titles can hide one. Read the diff even when checks pass. Check the repository
dashboard for updates still awaiting approval. The inventory records the
observed PR head SHA and flags unavailable queries. The reporter never approves,
rebases or merges PRs. Repository exclusions apply to this section too.

Example private baseline for one project

```json
{
  "owner": "example",
  "exclude": [],
  "repositories": {
    "project": {
      "branch": "main",
      "visibility": "public",
      "action_repositories": [],
      "workflow": "security.yml",
      "checks": {"security / Policy": 15368, "security / Secret scan": 15368, "security / Dependency review": 15368},
      "languages": ["actions"],
      "reviews": 0,
      "rules": []
    }
  }
}
```

Use the actual weekly workflow filename, required check names and issuing
app IDs. Record extra ruleset types under `rules` and the minimum required
approvals under `reviews`. For repositories with classic protection, the
optional `classic` field takes the reviewed output of `classic_controls`.
For an empty repository set `empty` to true and specify its visibility.
Review new and missing repositories before changing the baseline. The tool
never updates it automatically.

Schedule after the weekly workflows. A successful invocation writes a dated
Markdown report and JSON inventory even when there are findings. Check the
report contents. Treat a failed invocation or missing report as a monitoring
failure. A manual dispatch does not count as a scheduled run. The artifact
check compares the commit in the name and checks size and expiry. Use the
separate SHA-256 verification procedure for artifact contents.

Optionally set top-level `first_due` to the first expected completion deadline
with a UTC offset, for example `2030-01-07T10:00:00+10:00`. The reporter then
expects a scheduled run started within the 24 hours leading up to each weekly
deadline or later. Without this setting a missing or eight-day-old run is flagged.

For projects using automatic security fixes, set `security_fixes` to true in
the private baseline. The weekly report flags paused, disabled or unreadable
security update settings. The optional `update_files` mapping records each
reviewed Renovate and Dependabot path and its Git blob SHA. Review a changed
file list or hash before accepting it. The report never changes this mapping.

The bootstrap `--apply` step enables Dependabot alerts and automatic security
pull requests, then verifies the enabled and paused flags. Preview remains
read-only. This does not grant automatic merge permissions.

For private repositories, register the exact required `Secret scan` check
name (including any reusable workflow prefix) and app ID under `checks`.
Register applicable `Static analysis` checks the same way. The report verifies
each registered scan on the current default branch commit and checks that
the active rules still require it from the expected app.

The inventory records `coverage` separately from open alerts and other findings.

- `available` means the alert sources returned counts. Check findings for open alerts.
- `private` identifies disabled native scanners on a known private repository
  with passing, enforced CI scans. The report explicitly shows whether static
  analysis is registered. CI covers one commit and cannot provide push protection.
- `empty` separates known empty private repositories pending their first branch.
- `review` flags gaps such as unknown responses, disabled Dependabot, disabled
  public scanners or missing, unenforced or unsuccessful registered scans.

Disabled and unknown sources have no alert count. Review the findings even
when the scanner limitation is expected.

For Renovate files in `update_files` the report checks for an open bot-owned
Dependency Dashboard. An unchanged dashboard cannot prove a recent run.
For weekly Dependabot version updates, set `dependabot_jobs` to the expected
GitHub job names before the update suffix, for example
`["github_actions in /.", "uv in /."]`. The latest matching bot job must
succeed within eight days. Omit security-only ecosystems. The checks inspect
the first 100 open bot issues, dynamic runs or latest checks per repository.
Missing evidence requires review, including possible GitHub naming changes.

## Private repository analysis

Private callers generated by bootstrap include a SHA-pinned call to
`.github/workflows/static.yml`. On pull requests and default branch pushes,
require `analysis / Static analysis` from GitHub Actions after verifying the
check on a passing PR. Existing callers need an explicit change.

The job stages regular tracked files without repository ignore files. It runs
checksum-verified zizmor offline on workflows and action definitions at medium
severity and above. A digest-pinned Semgrep container scans selected Python,
JavaScript, TypeScript, Astro and shell files without network access. The seven
local rules check dynamic evaluation, unsafe deserialization, TLS settings,
direct request data in raw HTML and shell pipelines that execute downloads.
The job does not run project code or upload source or SARIF to a scanning
service. These targeted checks do not cover all languages, data flows or
templates. Keep native scanning and the separate secret check where available.

Review tool versions, hashes and rule changes together. Test clean and failing
fixtures and inspect skipped files before updating caller pins.


For each weekly baseline entry, including empty repositories, record
`action_repositories` as a list of reviewed third-party repositories, for
example `["astral-sh/setup-uv"]`. Use `[]` when none are needed. The reporter
flags missing baselines, unreadable permissions, unwanted publishers, missing
approvals in the list, disabled SHA enforcement and changed token defaults.
A live settings change never approves itself.
