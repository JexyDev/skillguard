# Changelog

All notable changes to SkillGuard follow Keep a Changelog and Semantic Versioning.

## [1.0.0] - 2026-12-28

### Added
- Zero-dependency TypeScript/Node.js 22 CLI (`skillguard scan`, `skillguard rules`) and programmatic API.
- 30 built-in detection rules across 7 categories: prompt injection, Unicode stealth/Trojan Source, dangerous shell execution, secrets (incl. high-entropy), data exfiltration, MCP config supply-chain risks, and `SKILL.md` hygiene.
- Text, JSON, Markdown, and SARIF 2.1.0 reporters for local CLI and GitHub Code Scanning.
- Inline suppression (`skillguard-ignore: RULE_ID`) and symlink-safe recursive scanning.
- Reusable GitHub Action (`action.yml`) and CI workflow (`.github/workflows/ci.yml`).
