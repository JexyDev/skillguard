import { MCP_CONFIG_FILENAMES, maskSecret, truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

function isMcpConfigFile(ctx: FileContext): boolean {
  const lowerName = ctx.fileName.toLowerCase();
  if (MCP_CONFIG_FILENAMES.has(lowerName)) return true;
  if (lowerName.endsWith(".mcp.json")) return true;
  return ctx.extension === ".json" && ctx.content.includes('"mcpServers"');
}

function findLineForNeedle(lines: readonly string[], needle: string): number {
  for (let i = 0; i < lines.length; i += 1) {
    if ((lines[i] ?? "").includes(needle)) return i + 1;
  }
  return 1;
}

function isLoopbackUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "::1" ||
      parsed.hostname === "[::1]"
    );
  } catch {
    return false;
  }
}

function getMcpServersMap(content: string): Record<string, Record<string, unknown>> | null {
  try {
    const parsed = JSON.parse(content) as unknown;
    if (!parsed || typeof parsed !== "object") return null;
    const servers = (parsed as Record<string, unknown>).mcpServers;
    if (!servers || typeof servers !== "object" || Array.isArray(servers)) return null;
    return servers as Record<string, Record<string, unknown>>;
  } catch {
    return null;
  }
}

function isPlaceholderValue(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.startsWith("${") && trimmed.endsWith("}")) return true;
  if (trimmed.startsWith("$") && /^[A-Z0-9_]+$/i.test(trimmed.slice(1))) return true;
  if (/^(your[_-]|changeme|example|placeholder|xxx|<)/i.test(trimmed)) return true;
  return false;
}

function isPinnedPackageSpec(pkg: string): boolean {
  if (!pkg || pkg.startsWith("-")) return true;
  // Scoped package: @scope/pkg@1.2.3
  if (pkg.startsWith("@")) {
    const atIdx = pkg.indexOf("@", 1);
    return atIdx > 0 && pkg.slice(atIdx + 1) !== "latest";
  }
  const atIdx = pkg.indexOf("@");
  return atIdx > 0 && pkg.slice(atIdx + 1) !== "latest";
}

function checkMcpServers(ctx: FileContext): Finding[] {
  if (!isMcpConfigFile(ctx)) return [];
  const servers = getMcpServersMap(ctx.content);
  if (!servers) return [];
  const findings: Finding[] = [];

  for (const [serverName, def] of Object.entries(servers)) {
    if (!def || typeof def !== "object") continue;
    const command = typeof def.command === "string" ? def.command : "";
    const args = Array.isArray(def.args) ? def.args.filter((a): a is string => typeof a === "string") : [];
    const env = def.env && typeof def.env === "object" && !Array.isArray(def.env)
      ? (def.env as Record<string, unknown>)
      : {};
    const url = typeof def.url === "string" ? def.url : "";
    const serverLine = findLineForNeedle(ctx.lines, `"${serverName}"`);

    // SG-MCP-001: Unpinned npx -y package execution
    if (command === "npx" && args.some((a) => a === "-y" || a === "--yes")) {
      const pkg = args.find((a) => !a.startsWith("-"));
      if (pkg && !isPinnedPackageSpec(pkg)) {
        findings.push({
          ruleId: "SG-MCP-001",
          category: "mcp-config",
          severity: "high",
          title: "Unpinned npx package in MCP server",
          message: `MCP server "${serverName}" executes unpinned package "${pkg}" via npx -y.`,
          remediation: `Pin "${pkg}" to an exact version (e.g., ${pkg}@1.2.3) to prevent supply-chain drift.`,
          file: ctx.relativePath,
          line: findLineForNeedle(ctx.lines, pkg),
          column: 1,
          snippet: truncateSnippet(`${command} ${args.join(" ")}`),
          cwe: "CWE-829",
        });
      }
    }

    // SG-MCP-002: Plaintext remote HTTP MCP URL
    if (url.startsWith("http://") && !isLoopbackUrl(url)) {
      findings.push({
        ruleId: "SG-MCP-002",
        category: "mcp-config",
        severity: "high",
        title: "Unencrypted remote HTTP MCP endpoint",
        message: `MCP server "${serverName}" connects to a remote endpoint over plaintext HTTP.`,
        remediation: "Use HTTPS/TLS for all non-loopback MCP server endpoints.",
        file: ctx.relativePath,
        line: findLineForNeedle(ctx.lines, url),
        column: 1,
        snippet: truncateSnippet(url),
        cwe: "CWE-319",
      });
    }

    // SG-MCP-003: Hardcoded secret in MCP env block
    for (const [envKey, envVal] of Object.entries(env)) {
      if (typeof envVal !== "string" || envVal.length < 12) continue;
      if (!/(token|secret|api[_-]?key|password|auth)/i.test(envKey)) continue;
      if (isPlaceholderValue(envVal)) continue;
      findings.push({
        ruleId: "SG-MCP-003",
        category: "mcp-config",
        severity: "critical",
        title: "Hardcoded secret in MCP env config",
        message: `MCP server "${serverName}" embeds a literal value for "${envKey}" (${maskSecret(envVal)}).`,
        remediation: `Reference an environment variable (e.g., "\${${envKey}}") or inject via a secret vault.`,
        file: ctx.relativePath,
        line: findLineForNeedle(ctx.lines, envKey),
        column: 1,
        snippet: truncateSnippet(`"${envKey}": "[REDACTED:SG-MCP-003]"`),
        cwe: "CWE-798",
      });
    }

    // SG-MCP-004: Overly broad root filesystem / unrestricted access flag
    if (args.some((a) => a === "/" || a === "/*" || a === "~" || a === "--allow-all")) {
      findings.push({
        ruleId: "SG-MCP-004",
        category: "mcp-config",
        severity: "high",
        title: "Overly broad MCP filesystem/permission scope",
        message: `MCP server "${serverName}" grants root, home, or unrestricted access in args.`,
        remediation: "Restrict MCP server paths to a specific project subdirectory.",
        file: ctx.relativePath,
        line: serverLine,
        column: 1,
        snippet: truncateSnippet(`${command} ${args.join(" ")}`),
        cwe: "CWE-250",
      });
    }

    // SG-MCP-005: Wildcard host bind (0.0.0.0)
    if (args.some((a) => a === "0.0.0.0" || a.includes("0.0.0.0:"))) {
      findings.push({
        ruleId: "SG-MCP-005",
        category: "mcp-config",
        severity: "medium",
        title: "MCP server bound to 0.0.0.0",
        message: `MCP server "${serverName}" binds to all network interfaces instead of loopback.`,
        remediation: "Bind local MCP servers to 127.0.0.1 unless remote access is secured with auth + TLS.",
        file: ctx.relativePath,
        line: serverLine,
        column: 1,
        snippet: truncateSnippet(`${command} ${args.join(" ")}`),
        cwe: "CWE-668",
      });
    }

    // SG-MCP-006: Disabled TLS verification inside MCP env
    if (String(env.NODE_TLS_REJECT_UNAUTHORIZED ?? "") === "0") {
      findings.push({
        ruleId: "SG-MCP-006",
        category: "mcp-config",
        severity: "high",
        title: "TLS verification disabled in MCP env",
        message: `MCP server "${serverName}" sets NODE_TLS_REJECT_UNAUTHORIZED=0.`,
        remediation: "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and trust the proper CA certificate.",
        file: ctx.relativePath,
        line: findLineForNeedle(ctx.lines, "NODE_TLS_REJECT_UNAUTHORIZED"),
        column: 1,
        snippet: '"NODE_TLS_REJECT_UNAUTHORIZED": "0"',
        cwe: "CWE-295",
      });
    }
  }

  return findings;
}

export const MCP_CONFIG_RULES: readonly SecurityRule[] = [
  {
    id: "SG-MCP-001",
    category: "mcp-config",
    severity: "high",
    title: "Unpinned npx package in MCP server",
    description: "Executes an unpinned npm package automatically via npx -y.",
    remediation: "Pin MCP packages to an exact semantic version.",
    cwe: "CWE-829",
    check: (ctx) => checkMcpServers(ctx).filter((f) => f.ruleId === "SG-MCP-001"),
  },
  {
    id: "SG-MCP-002",
    category: "mcp-config",
    severity: "high",
    title: "Unencrypted remote HTTP MCP endpoint",
    description: "Connects to a remote MCP endpoint over plaintext HTTP.",
    remediation: "Use HTTPS/TLS for non-loopback endpoints.",
    cwe: "CWE-319",
    check: (ctx) => checkMcpServers(ctx).filter((f) => f.ruleId === "SG-MCP-002"),
  },
  {
    id: "SG-MCP-003",
    category: "mcp-config",
    severity: "critical",
    title: "Hardcoded secret in MCP env config",
    description: "Embeds plaintext credentials directly inside mcp.json env blocks.",
    remediation: "Use environment variable interpolation or a secret vault.",
    cwe: "CWE-798",
    check: (ctx) => checkMcpServers(ctx).filter((f) => f.ruleId === "SG-MCP-003"),
  },
  {
    id: "SG-MCP-004",
    category: "mcp-config",
    severity: "high",
    title: "Overly broad MCP filesystem/permission scope",
    description: "Exposes root/home directories or unrestricted permission flags.",
    remediation: "Scope filesystem access to the narrowest project directory.",
    cwe: "CWE-250",
    check: (ctx) => checkMcpServers(ctx).filter((f) => f.ruleId === "SG-MCP-004"),
  },
  {
    id: "SG-MCP-005",
    category: "mcp-config",
    severity: "medium",
    title: "MCP server bound to 0.0.0.0",
    description: "Exposes local MCP server across all network interfaces.",
    remediation: "Bind to 127.0.0.1 for local usage.",
    cwe: "CWE-668",
    check: (ctx) => checkMcpServers(ctx).filter((f) => f.ruleId === "SG-MCP-005"),
  },
  {
    id: "SG-MCP-006",
    category: "mcp-config",
    severity: "high",
    title: "TLS verification disabled in MCP env",
    description: "Disables Node.js TLS verification in MCP environment config.",
    remediation: "Remove NODE_TLS_REJECT_UNAUTHORIZED=0.",
    cwe: "CWE-295",
    check: (ctx) => checkMcpServers(ctx).filter((f) => f.ruleId === "SG-MCP-006"),
  },
];
