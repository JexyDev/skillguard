# PROJECT_CONTEXT.md — SkillGuard

- **Repository:** `https://github.com/JexyDev/skillguard` (MIT, Public)
- **Purpose:** Zero-dependency static security & supply-chain scanner for AI agent skills (`SKILL.md`), hooks, and MCP configs (`mcp.json`) with SARIF 2.1.0, JSON, Markdown, and text reporters.
- **Stack:**
  - **Runtime:** Node.js `>=22.13.0` (ESM, strict TypeScript 5.8, zero runtime dependencies)
  - **Testing:** `node:test` + `node:assert/strict`
  - **CI/CD:** GitHub Actions (`.github/workflows/ci.yml`) + reusable composite action (`action.yml`)
- **Verification Commands:**
  - `npm run typecheck`
  - `npm run build`
  - `npm test`
  - `npm run scan:self`
  - `npm run verify`
- **Design Guarantees:**
  - Symlink-safe directory traversal (never follows symlinks out of target root).
  - Binary files and files > 1 MiB are skipped deterministically.
  - Detected secrets are masked/redacted in snippets and messages.
