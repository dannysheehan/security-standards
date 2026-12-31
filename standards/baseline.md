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
