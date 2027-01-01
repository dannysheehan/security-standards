# Security baseline 1.0

## Default branch

Protect the actual default branch against deletion and history rewrites. Require pull requests and successful GitHub Actions checks tied to the Actions application. Solo maintainers can use zero approvals. Prefer independent approval for shared repositories. Preserve stricter existing reviews. Require private reporting where available.

## Dependency and workflow integrity

Pin external actions and reusable workflows to reviewed full Git commit SHAs, and container images to SHA-256 digests. Keep the token read-only with explicit permissions and disable checkout credential persistence. Isolate exceptional publishing jobs from untrusted code. Never execute a PR checkout under privileged triggers. Verify release signatures or upstream build attestations where available and require reviewed digests for downloads. Review and test updates before merging.

Enable Dependabot alerts, native secret scanning and push protection where supported. Use a redacting CI secret scan and dependency review. Keep private findings off public issue trackers. Rotate exposed credentials first. Record separate, approved exceptions with a compensating control, owner, expiry and review link. Do not allow a PR to exempt itself. Exceptions here require manual review and cannot disable shared checks through a change to the caller's policy file.

## Profiles

- General repositories use the common controls. Add local checks for builds, deployment, restore and release integrity.
- Ansible repositories use full upstream Git SHAs for collections and roles and install with `--no-deps`. Include transitive dependencies explicitly. Run syntax, lint and disposable integration tests. The common check covers standard requirements paths. Retain local validation of unusual paths and installation commands.
- Python repositories commit a lockfile and verify the resolver inputs match before running tests. Use hash-enforced or frozen installations. The common profile checks lockfile presence for pyproject projects. Teams supply their own dependency resolver and test commands.
- Go repositories commit go.mod and go.sum when required. Check tidy drift, verify dependencies, run tests and govulncheck. Pin tool versions and avoid automatic toolchain downloads. The shared job targets a root module. Validate nested modules and workspaces separately.
- For infrastructure and containers, verify image digests, package keys and archive digests before use. Review plans and confirm deployment targets. Keep untrusted jobs on isolated disposable hosts. Never reuse a single-job VM. Forward diagnostic logs securely before disposal.

## Review cycle

Run the read-only branch control and SPDX export weekly. Review the account inventory weekly for unregistered repositories, missed scans, credential risk and expired exceptions. Prioritise active exposures and critical advisories, then absent protections and other dependency alerts. Verify reports against GitHub when access is incomplete. A passing guard cannot defend against edits to its own workflow by an authorised maintainer. Review workflow diffs carefully.

## Dependency update ownership

Use one routine updater per package ecosystem. Keep GitHub Dependabot alerts
and automated security fixes enabled separately. Require manual review and
successful CI for every merge. Security fixes do not wait for the routine
update window. Treat missing registry timestamps as a reason to inspect the
source and digest before approving.

For Renovate projects, extend this repository's `renovate.json` at a reviewed
full commit SHA using `github>OWNER/security-standards:renovate#SHA`. The
preset also governs this repository. It assumes Dependabot security fixes
are enabled. Verify that setting when creating a project. Keep local custom
managers, digest checks, required companion checksums and tighter limits.
Group routine minor and patch changes by manager and review majors separately.
Check the dashboard after changing a preset reference.

For Dependabot projects, use weekly version updates with a seven-day cooldown
and groups restricted to minor and patch version updates. Keep lockfile-aware
ecosystems such as uv. Where Renovate owns version updates, set any retained
Dependabot version PR limits to zero and verify security updates remain enabled.
Review bot ownership during onboarding and whenever a package manager changes.

- [Mend Renovate administration and troubleshooting](mend-renovate.md)
- [Renovate shared presets](https://docs.renovatebot.com/config-presets/)
- [Dependabot update options](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference)

## Actions publisher policy

Use selected actions with GitHub-authored actions enabled. Disable blanket
Marketplace verified-creator access. Allow third-party repositories individually
after reviewing their source and nested actions. Require full commit SHA pins
in repository settings and retain the workflow guard for reusable workflows.
Use read-only defaults and disable Actions creation and approval of PRs.
Keep stricter policies and review required third-party changes separately
from the PR requesting access. Review the approved list weekly.

- [GitHub Actions repository settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository)
