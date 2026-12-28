# Security Policy

## Reporting a Vulnerability

If you discover a scanner bypass, regex ReDoS vector, or traversal bug in **SkillGuard**, please open a private security advisory on GitHub at [JexyDev/skillguard/security](https://github.com/JexyDev/skillguard/security) or email `jeremyddarell@gmail.com`.

Please include:
- A minimal synthetic reproduction file (do **not** send real credentials)
- Expected vs. actual rule output
- Node.js version and SkillGuard version

## Scope Note

SkillGuard is a static analysis defense-in-depth tool. It complements — and does not replace — runtime sandboxing, least-privilege permissions, or live MCP policy gateways such as [AgentGate](https://github.com/JexyDev/agentgate).
