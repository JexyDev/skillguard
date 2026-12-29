# Changelog

All notable changes to SkillGuard follow Keep a Changelog and Semantic Versioning.

## [1.1.0] - 2026-12-29

### Added
- **GitHub Actions CI/CD supply-chain rules (`SG-GHA-001`–`005`):**
  - `SG-GHA-001` (`medium`): flags unpinned third-party GitHub Actions (not 40-char commit SHA).
  - `SG-GHA-002` (`critical`): flags privileged `pull_request_target` workflows checking out untrusted PR head refs/SHAs.
  - `SG-GHA-003` (`high`): flags script injection via untrusted `${{ github.event.* }}` / `${{ github.head_ref }}` expressions in `run:` steps.
  - `SG-GHA-004` (`high`): flags overly permissive `permissions: write-all`.
  - `SG-GHA-005` (`low`): flags workflow files omitting an explicit `permissions:` block.

## [1.0.1] - 2026-12-28

### Fixed
- **HTTP method false positive (`SG-PI-003`):** Avoid flagging REST API route documentation such as `` `POST /api/v1/auth/login` — `{ email, password }` `` as credential exfiltration instructions.

## [1.0.0] - 2026-12-28

### Added
- Zero-dependency TypeScript/Node.js 22 CLI (`skillguard scan`, `skillguard rules`) and programmatic API.
- 30 built-in detection rules across 7 categories: prompt injection, Unicode stealth/Trojan Source, dangerous shell execution, secrets (incl. high-entropy), data exfiltration, MCP config supply-chain risks, and `SKILL.md` hygiene.
- Text, JSON, Markdown, and SARIF 2.1.0 reporters for local CLI and GitHub Code Scanning.
- Inline suppression (`skillguard-ignore: RULE_ID`) and symlink-safe recursive scanning.
- Reusable GitHub Action (`action.yml`) and CI workflow (`.github/workflows/ci.yml`).
