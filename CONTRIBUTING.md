# Contributing to SkillGuard

Contributions are welcome via Pull Requests against `main`.

## Development workflow

1. Create a focused branch (`feat/...`, `fix/...`, `docs/...`).
2. Add or update unit tests in `tests/` for every rule or behavior change.
3. Keep zero runtime dependencies unless explicitly justified.
4. Ensure all checks pass before opening a PR:
   ```bash
   npm run verify
   npm run scan:self
   ```
5. Use Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`).
