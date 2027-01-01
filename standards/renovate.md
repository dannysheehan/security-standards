# A practical introduction to Renovate

**Most weeks, your job is to review changes.** Renovate finds newer versions,
edits the files that select them and opens pull requests (PRs). GitHub Actions
runs the repository's checks. You decide whether to merge, defer or investigate.
You can merge a good bot PR directly. A replacement PR is useful when several
files must change together and the bot has only worked out part of the change.

**Where does Renovate run?** Mend runs the updater for us. GitHub hosts
the dashboard, PRs and CI results. See [Mend Renovate administration and
troubleshooting](mend-renovate.md) for a diagram, a portal walkthrough and
the Proxmox example.

## Why use it?

Imagine a workflow that uses a third-party GitHub Action. A version label such
as `v4` can move to different code. A **pin** records the exact Git commit
to run. A container image digest serves a similar purpose. This lets you see
and review changes before they run on the default branch.

Pins also leave you on old code until someone changes them. Renovate does that
bookkeeping. A pin identifies the code you selected. It cannot tell you whether
the publisher was compromised or whether the new code works in your environment.

## A weekly review

1. **Check security alerts first.** Open GitHub's Security tab. Investigate
   urgent fixes as soon as they arrive, even outside the weekly window.
   Dependabot handles vulnerability alerts and automated security fixes where
   enabled. Renovate handles routine upgrades in repositories using this preset.
   Some projects use Dependabot for routine updates too. Choose one routine
   updater per ecosystem to avoid duplicate PRs.
2. **Open Issues → Dependency Dashboard.** Start with the open PRs. Look for
   pending updates, ignored versions and configuration errors if an expected PR
   is missing. Leave the dashboard issue open. Read checkbox labels carefully.
   Ticking one can ask the bot to take an action on its next run.
3. **Read Files changed and the upstream release notes.** Check the publisher,
   version and exact commit or image digest. Check any companion checksums and
   lockfiles. For a grouped PR, review each dependency. Investigate unexpected
   sources, new install scripts or broader permissions before running more tests.
4. **Use the table below and check CI on the latest commit.** Merge reviewed
   changes when the required checks and relevant tests pass. Check for deployment
   workflows before merging. Verify the result on the default branch afterward.

| What you see | What to do |
| --- | --- |
| Small patch, expected files, green checks | Check the release notes and test coverage. Merge directly if they cover the affected behaviour. |
| Major release, runtime change or infrastructure component | Read migration notes and check compatibility. Test the affected path in isolation or staging. Plan how to roll back. |
| Red CI | Read the first failing step. Compare with the default branch. Retry a transient failure. Fix a reproducible incompatibility before merging. |
| An update you want later | Leave it open if you plan to revisit it soon. Closing a PR can suppress the same proposal. Use the dashboard to request a retry where offered. |
| Repeated proposals outside a supported range | Record the range in that project's Renovate rules. Revisit the rule when support changes. |
| Unexpected publisher, digest or permissions | Pause the merge. Verify the upstream release independently and investigate discrepancies privately. |

## Worked example from Turing Pi

The [Dependency Dashboard](https://github.com/dannysheehan/turing-pi-docker-swarm/issues/27)
and three PRs illustrate when extra work is worthwhile.

- [#40](https://github.com/dannysheehan/turing-pi-docker-swarm/pull/40) proposed
  Python 3.15.3 in `.python-version`. Despite the Docker wording in the title,
  this file selects the Python interpreter on the machine running Ansible.
  The project required Python 3.14 and the pinned installer could not find
  the requested interpreter. Retrying CI would leave that mismatch in place.
- [#41](https://github.com/dannysheehan/turing-pi-docker-swarm/pull/41) proposed
  version 14 of the Ansible collection `community.general`. CI passed. The
  roles use its 1Password lookup, so a useful extra test was to substitute a
  fake 1Password command and check that repeated reads produced the same Swarm
  secret name. This exercised the lookup without accessing a live vault or cluster.
- [#42](https://github.com/dannysheehan/turing-pi-docker-swarm/pull/42) combined
  that collection pin with Python 3.14.11 and a compatible version of `uv`,
  the installer. A local rule now limits `.python-version` to stable 3.14
  patches. When adopting Python 3.15, review the rule, project requirement,
  installer support and lockfile together.

**Next time**, a 3.14 patch can go through normal review. If the installer
cannot download it, check which Python builds the pinned `uv` supports.
The version rule alone cannot guarantee availability.

## Why hasn't an update appeared?

The [shared preset](../renovate.json) sets these defaults.

- The window for new routine branches is Monday from midnight to 6 am Brisbane
  time. The bot must run during that window. Existing branches can refresh
  outside it.
- Releases normally wait seven days and require a release timestamp. This
  gives maintainers time to discover problems. Check local overrides. For
  example, Turing Pi allows missing Docker timestamps, so verify the source
  and digest manually when the date is unavailable.
- Up to four Renovate PRs can be open per repository. Selected ecosystems
  group minor and patch updates. Major updates are reviewed separately.
  Automatic merging is off.

For a new repository, follow the [onboarding instructions](../README.md#new-repositories).
Confirm the Renovate app can access the repository, check the local
`renovate.json` and verify Dependabot security updates separately. The shared
preset disables Renovate's own vulnerability PRs. That setting alone does
not enable Dependabot.

A repository's `extends` entry selects a reviewed commit of the shared preset.
Changes here reach that repository when its preset pin is updated. Keep rules
specific to one application in its own repository.

## Further reading

- [Our dependency update policy](baseline.md#dependency-update-ownership)
- [Renovate's Dependency Dashboard](https://docs.renovatebot.com/key-concepts/dashboard/)
- [How Renovate tracks pull requests](https://docs.renovatebot.com/key-concepts/pull-requests/)
- [How schedules work](https://docs.renovatebot.com/key-concepts/scheduling/)
