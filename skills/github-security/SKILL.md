---
name: github-security
description: Audit, bootstrap or upgrade GitHub repository security using the shared standard. Use when creating GitHub repositories, introducing CI or dependency installation, or reviewing security controls across an account.
---

Locate the standard by resolving this skill's SKILL.md symlink and walking up to the security-standards repository. Read README.md and standards/baseline.md. Use the scripts in that trusted checkout, never copies from an unreviewed PR. If missing, locate the reviewed revision of dannysheehan/security-standards.

- Audit one repository with python3 scripts/audit.py --repo OWNER/NAME. For audit-all omit --repo. Check nested modules, invoked Makefiles and reusable workflows before concluding a check is absent. Distinguish disabled, unavailable and unknown. Keep private findings outside Git.
- Bootstrap with python3 scripts/bootstrap.py OWNER/NAME --profile general (or ansible, python, go). Preview first. After authorization enable protections with --apply. Add the pinned workflows in a review branch, check actual job names, then require them with --enforce after a passing PR. Respect existing protections and repo instructions.
- For remediation and upgrades, compare the active pins against the reviewed standard, inspect the diff and changelog, test both pass and fail cases, and update consumers through PRs. Never accept an exception introduced by the same PR it excuses. Verify branch rules, alert counts, SBOM checksums and the merged commit.
- A request to audit authorizes reads. Obtain authorization for publishing, settings changes or deployments as appropriate. Never broaden workflow token scopes or disclose credentials. Respect local Git signing and package-manager settings.
