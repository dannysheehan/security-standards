# Mend Renovate administration and troubleshooting

**Start in GitHub to review an update. Open Mend when you need to explain
what the bot did.** For example, if you expected a new PR and there isn't
one, the portal can tell you whether Renovate ran, which dependencies it
found and what it decided.

[Open the account in Mend](https://developer.mend.io/github/dannysheehan) ·
[Review the GitHub App installation](https://github.com/settings/installations) ·
[Use the weekly review checklist](renovate.md#a-weekly-review)

## What runs where?

**Renovate** is an [open-source dependency updater](https://github.com/renovatebot/renovate).
It reads files in a repository, recognises dependencies, looks up available
releases and proposes edits. A dependency might be a Python package, a GitHub
Action that runs during a build, or a container image used by an Ansible role.

**Mend** maintains Renovate and runs the hosted service used here. The
**Mend Developer Portal** shows the service's settings and job history.
The **GitHub App** gives the service permission to work in selected repositories.
**GitHub Actions** runs the tests defined in the repository when a PR arrives.
A successful Mend job tells you the updater finished. A passing Actions check
tells you a particular test passed. Neither establishes that a release is safe
to deploy.

```mermaid
flowchart TD
    A["GitHub App access"] --> R["Renovate job hosted by Mend"]
    P["Shared preset at a reviewed commit"] --> C["Repository renovate.json"]
    C --> R
    U["Upstream releases and registries"] --> R
    R --> M["Mend portal: job logs and detected dependencies"]
    R --> D["GitHub issue: Dependency Dashboard"]
    D -->|Request an update| R
    R -->|Eligible update| PR["GitHub pull request"]
    B["Dependabot security update when available"] --> PR
    PR --> T["GitHub Actions checks"]
    T --> H["Maintainer reviews changes and test coverage"]
    H -->|Approved| G["Merge and verify the default branch"]
```

## Why this matters for supply chain security

Suppose a workflow uses `publisher/action@v4`. The publisher can move the
`v4` tag. A future build could then run different code even though nobody
changed the workflow. That matters because the action runs inside CI, with
access to the checked-out code and whatever permissions the job grants.

A full commit SHA records the exact action revision. An image digest does
the same for container content. A lockfile with hashes records the package
artifacts the installer should accept. Now an upgrade produces a diff you
can inspect. The trade-off is that an old pin can keep a vulnerable version
in use indefinitely. Renovate finds replacements and makes that maintenance
visible.

| Control | What it buys us | What still needs judgement |
| --- | --- | --- |
| Pin the source and verify the digest | A moved tag cannot silently replace the approved artifact. | A compromised publisher can ship a malicious new release with a valid digest. Check the source, release notes and available attestations. |
| Wait seven days for routine releases | Gives upstream maintainers time to withdraw a bad release. | An urgent security fix may need action today. Check GitHub security alerts separately. |
| Keep CI permissions read-only and isolate secrets | Limits what a dependency can change or access while CI tests a PR. | PR code may run before merge. Inspect changes to scripts, workflows and permissions before granting access or rerunning privileged jobs. |
| Require checks and manual review | Catches broken updates and gives a maintainer a chance to stop a change. | Verify behaviour that CI cannot exercise, such as storage networking or a live upgrade. |

For a real example, see [the Turing Pi controller upgrade](renovate.md#worked-example-from-turing-pi).
A newer interpreter existed, but the project and installer could not use it.

## Read a repository in the Mend portal

1. Sign in to [Mend Developer Portal](https://developer.mend.io/) with GitHub.
   Choose **dannysheehan**, then the repository. Check its name and default
   branch before changing anything.
2. Under **Repo Engine Settings**, find **Dependency Updates (Renovate)**.
   **Interactive** allows Renovate to create issues and PRs when policy permits.
   **Silent** performs lookups without creating them. If disabled, check whether
   another tool owns updates before enabling it. Other entries such as SAST
   (source analysis), SCA (dependency security analysis) and IaC
   (infrastructure configuration analysis) are separate capabilities.
3. Open **Recent jobs**. Check the reason, completion time and status. Pending
   means the job is queued. Open a completed job and inspect its log for the
   dependency name, config errors or lookup failures. A Renovate PR footer
   can also link to the repository job log. Keep raw logs private.
4. Open **Detected Dependencies**. Find the file and current version. If an
   Ansible variable is missing, check the repository's custom manager. This
   is the rule that tells Renovate how to read a version embedded in YAML.
   Compare its file pattern and the nearby `# renovate:` comment with a
   working example.
5. Check **Renovate Updates** and the repository's **Issues → Dependency
   Dashboard**. The dashboard explains which proposals are waiting, ignored
   or open. Read the checkbox text before selecting anything.

To repeat discovery after changing access or configuration, choose **Actions →
Run Renovate scan** in Mend. Check the job status afterward. A manual scan
requests another evaluation. The repository's age, schedule and approval
rules can still defer updates.

### Worked example from Proxmox

The repository had a valid `renovate.json` and GitHub Issues enabled, but the
weekly report could not find a bot-owned dashboard. Here is how we narrowed
it down.

| Observation | What it told us |
| --- | --- |
| GitHub showed **All repositories** for Renovate. | The installation included the repository. |
| [Mend showed Proxmox](https://developer.mend.io/github/dannysheehan/homelab-proxmox-cluster) in **Interactive** mode with a pending job. | The service could see the repository. A queued job had yet to finish. |
| We requested a scan. Renovate opened [Dependency Dashboard #8](https://github.com/dannysheehan/homelab-proxmox-cluster/issues/8). | The bot could publish issues. The next weekly report cleared the finding. |
| The dashboard listed Ubuntu 24.04 → 26.04 under **Awaiting Schedule**. | This was a GitHub Actions runner in `supply-chain-guard.yml`. It could wait until Monday. No Proxmox host upgrade was involved. |

This is why **zero open PRs** and **no pending updates** mean different
things. The weekly report counts open PRs. The dashboard also shows work
that has yet to become a PR.

## Troubleshoot a missing or failed update

| Symptom | Check first | Next step |
| --- | --- | --- |
| Repository absent from Mend | GitHub Settings → Applications → Installed GitHub Apps → Renovate → Configure | Confirm the correct account and repository selection. Review permissions before expanding access. |
| No Dependency Dashboard | Issues enabled, engine mode, default branch config and latest completed job | Check for `dryRun`, config errors or a disabled dashboard. After fixing the cause, request a scan and verify the issue author is `renovate[bot]`. |
| Package missing after a completed scan | Detected Dependencies and job log | Check the file path, manager and registry lookup. Repeated scans cannot fix an unmatched file pattern. |
| Update found but no PR | Dashboard and [shared scheduling rules](renovate.md#why-hasnt-an-update-appeared) | Check the release age, supported version range, Monday window, PR limit and any required approval. |
| Closed or ignored update | Dashboard entry for that version | Request a retry only if you have reconsidered the update. Closing the dashboard itself loses a useful view of the queue. |
| PR fails CI | First failed step on the latest head commit | Compare with the default branch. Refresh companion checksums or a hashed lockfile when required. Keep the guard enabled. |
| Both bots propose the same routine update | `renovate.json` and `.github/dependabot.yml` | Pick one routine updater for that ecosystem. Preserve Dependabot alerts and security fixes. |

**Dashboard approval permits a proposal.** It does not approve a merge or
supply missing checksums. For example, before requesting a Multus update,
plan to review the manifest, matching image digest and versioned patch in
the same PR. See the [Pi K3s dashboard](https://github.com/dannysheehan/pi-k3s-cluster/issues/44).

## Add a new repository

The GitHub App's **All repositories** selection includes future repositories
owned by the account. It also expands the impact of a compromised app. Review
[installed app permissions](https://docs.github.com/en/apps/using-github-apps/reviewing-and-modifying-installed-github-apps)
when adding sensitive projects. If a repository must remain outside the app's
access, change the GitHub installation scope. Silent mode still allows reads.

1. Follow the [repository bootstrap procedure](../README.md#new-repositories).
   Decide who handles routine updates for each ecosystem. For a Dependabot-only
   project, check the update jobs and avoid enabling overlapping Renovate PRs.
2. For Renovate, use the [shared preset](../renovate.json) at a reviewed full
   commit SHA. The repository's `extends` entry selects the policy revision.
   Keep local compatibility rules and custom managers. A change to the shared
   preset reaches a pinned consumer when its reference is updated.
3. Verify Dependabot alerts and security updates independently. Our preset
   disables Renovate's vulnerability PRs to avoid duplicates. Verify that
   GitHub is providing the intended coverage.
4. Check the mode in Mend. [Mend documents a Silent default for some
   all-repository installations](https://docs.renovatebot.com/mend-hosted/hosted-apps-config/).
   Inspect the individual repository before changing any account-wide setting.
5. Verify a completed scan, the bot-owned dashboard and an expected dependency.
   Check that CI actually runs on a PR. Register the reviewed configuration
   in the private weekly baseline and confirm the next report includes it.
   Keep private inventories and access decisions outside Git.

## Monday routine

- **Midnight to 6 am Brisbane time** is the shared window for creating routine
  branches. Mend controls when its workers run. A [schedule](https://docs.renovatebot.com/key-concepts/scheduling/)
  limits eligible times and does not guarantee a job at midnight.
- **10:30 am Brisbane time** is the account's scheduled [private weekly
  review](../README.md#weekly-account-report). Start with alerts and missing
  coverage. Investigate broken checks, plan major upgrades and review routine
  diffs. Use the [weekly checklist](renovate.md#a-weekly-review).
- **Any day** investigate urgent advisories immediately. A missing report,
  unavailable alert source or failed scan leaves a gap in what you know.
  Check the underlying service before concluding everything is current.

For more detail, see [Mend job logs and configuration](https://docs.renovatebot.com/mend-hosted/hosted-apps-config/),
[dashboard controls](https://docs.renovatebot.com/key-concepts/dashboard/)
and [our update ownership policy](baseline.md#dependency-update-ownership).
