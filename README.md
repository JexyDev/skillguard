# SkillGuard

**Zero-dependency static security & supply-chain scanner for AI agent skills (`SKILL.md`), hooks, and Model Context Protocol configs (`mcp.json`).**

Built with strict **TypeScript** and **Node.js 22+**, emitting **text**, **JSON**, **Markdown**, and **SARIF 2.1.0** (GitHub Code Scanning ready) reports with deterministic CI exit codes.

> Designed to complement runtime MCP gateways such as **[AgentGate](https://github.com/JexyDev/agentgate)**: **SkillGuard** audits skills and configs *before installation*, while **AgentGate** enforces policies *during live tool execution*.

## Why SkillGuard?

Engineering teams installing third-party `SKILL.md` packs, coding-agent hooks, and MCP servers face real pre-install risks:

- Hidden prompt-injection directives and Trojan Source / zero-width Unicode smuggling
- Unverified `curl | sh`, base64-decoded execution, reverse shells, and destructive `rm -rf /`
- Hardcoded cloud/LLM/GitHub tokens, PEM private keys, and high-entropy credentials
- Credential-store harvesting (`~/.ssh`, `~/.aws`, `/etc/shadow`) and webhook/tunnel exfiltration sinks
- Supply-chain flaws in `mcp.json` (unpinned `npx -y`, plaintext remote HTTP, hardcoded `env` secrets, `0.0.0.0` binds, broad `/` mounts, `NODE_TLS_REJECT_UNAUTHORIZED=0`)

## Quick start

```bash
git clone https://github.com/JexyDev/skillguard.git
cd skillguard
npm ci
npm run build

# Scan a skills directory or repository
node dist/src/cli.js scan ./path/to/skills

# Emit GitHub Code Scanning SARIF 2.1.0
node dist/src/cli.js scan . --format sarif --fail-on high --output skillguard.sarif

# Emit Markdown summary for PR comments
node dist/src/cli.js scan . --format markdown

# List all built-in detection rules
node dist/src/cli.js rules
```

## CLI options & exit codes

| Flag | Description | Default |
| :--- | :--- | :--- |
| `--format <text\|json\|markdown\|sarif>` | Output format | `text` |
| `--fail-on <critical\|high\|medium\|low>` | Fail threshold for exit code `1` | `high` |
| `--output <file>` | Write output to a file instead of stdout | stdout |
| `--exclude <path>` | Exclude a directory or relative path (repeatable) | none |
| `--enable-rule <ID>` | Run only the specified rule ID(s) (repeatable) | all |
| `--disable-rule <ID>` | Skip the specified rule ID(s) (repeatable) | none |

**Exit codes:** `0` pass · `1` findings at or above `--fail-on` · `2` invalid CLI args or unreadable target.

### Inline suppression

Suppress an intentionally reviewed false positive on the same or preceding line:

```markdown
<!-- skillguard-ignore: SG-PI-004 -->
```

```bash
# skillguard-ignore: SG-SH-006
chmod 777 ./local-sandbox-dir
```

## Rule catalog (35 rules across 8 categories)

| Category | Rule IDs | Coverage |
| :--- | :--- | :--- |
| **Prompt Injection** | `SG-PI-001` – `SG-PI-005` | Instruction override, user concealment, secret exfil instructions, hidden HTML comments, jailbreaks |
| **Unicode Stealth** | `SG-UNI-001` – `SG-UNI-002` | Zero-width invisible chars, Trojan Source bidirectional override controls |
| **Shell Execution** | `SG-SH-001` – `SG-SH-006` | `curl\|sh`, `base64 -d \| sh`, reverse shells, destructive `rm -rf /`, `eval`/shell exec, `chmod 777` |
| **Secrets** | `SG-SEC-001` – `SG-SEC-006` | AWS keys, OpenAI/Anthropic keys, GitHub tokens, PEM private keys, JWTs, high-entropy literals |
| **Data Exfiltration** | `SG-EXF-001` – `SG-EXF-004` | `~/.ssh`/`~/.aws`/`/etc/shadow` access, webhook/tunnel sinks, env/file uploads, disabled TLS |
| **MCP Config** | `SG-MCP-001` – `SG-MCP-006` | Unpinned `npx -y`, plaintext remote HTTP, hardcoded `env` secrets, broad `/` mounts, `0.0.0.0` bind, disabled TLS |
| **GitHub Actions** | `SG-GHA-001` – `SG-GHA-005` | Unpinned third-party actions, `pull_request_target` untrusted head checkout, `run:` script injection, `write-all`, missing `permissions:` |
| **Hygiene** | `SG-HYG-001` | Missing `name` / `description` YAML frontmatter in `SKILL.md` |

## GitHub Actions usage

```yaml
- name: Scan AI skills & MCP configs
  uses: JexyDev/skillguard@main
  with:
    target: .
    format: sarif
    fail-on: high
    output: skillguard.sarif

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: skillguard.sarif
```

## Verification

```bash
npm run verify      # typecheck + build + node:test suite
npm run scan:self   # dogfood scan against SkillGuard source
```

## License

MIT License — see [LICENSE](LICENSE).
