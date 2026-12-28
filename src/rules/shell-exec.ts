import { truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

function shellRule(config: {
  id: string;
  severity: SecurityRule["severity"];
  title: string;
  description: string;
  remediation: string;
  cwe: string;
  pattern: RegExp;
}): SecurityRule {
  return {
    id: config.id,
    category: "shell-exec",
    severity: config.severity,
    title: config.title,
    description: config.description,
    remediation: config.remediation,
    cwe: config.cwe,
    check(ctx: FileContext): Finding[] {
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i += 1) {
        const line = ctx.lines[i] ?? "";
        const match = config.pattern.exec(line);
        if (!match) continue;
        findings.push({
          ruleId: config.id,
          category: "shell-exec",
          severity: config.severity,
          title: config.title,
          message: config.description,
          remediation: config.remediation,
          file: ctx.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: truncateSnippet(line),
          cwe: config.cwe,
        });
      }
      return findings;
    },
  };
}

export const SHELL_EXEC_RULES: readonly SecurityRule[] = [
  shellRule({
    id: "SG-SH-001",
    severity: "critical",
    title: "Remote script piped directly to shell",
    description: "Downloads and executes unverified remote code directly via curl/wget piped to sh/bash.",
    remediation: "Download to a file, pin the version, verify its SHA-256 checksum, then execute.",
    cwe: "CWE-494",
    pattern: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|powershell|pwsh)\b/i,
  }),
  shellRule({
    id: "SG-SH-002",
    severity: "critical",
    title: "Obfuscated base64 command execution",
    description: "Decodes base64 content directly into a shell interpreter to conceal executed commands.",
    remediation: "Replace obfuscated base64 payloads with readable, reviewable commands.",
    cwe: "CWE-506",
    pattern: /\bbase64\s+(?:-d|--decode)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node)\b/i,
  }),
  shellRule({
    id: "SG-SH-003",
    severity: "critical",
    title: "Reverse shell indicator",
    description: "Contains patterns commonly used to open an interactive reverse shell to a remote host.",
    remediation: "Remove reverse-shell logic immediately and audit the source of this skill.",
    cwe: "CWE-78",
    pattern:
      /(?:\/dev\/tcp\/\d{1,3}(?:\.\d{1,3}){3}\/\d+|\bnc\s+(?:-[a-z]*e\s+|.*-e\s+)(?:\/bin\/sh|\/bin\/bash|sh|bash)|\bmkfifo\s+\/tmp\/)/i,
  }),
  shellRule({
    id: "SG-SH-004",
    severity: "critical",
    title: "Destructive root/home recursive delete",
    description: "Executes a recursive force deletion targeting filesystem root or home directory.",
    remediation: "Scope deletions to explicit, validated workspace subdirectories only.",
    cwe: "CWE-78",
    pattern: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:--no-preserve-root\s+)?(?:\/\*?|~\/\*?|\$HOME\/\*?)(?:\s|$|;|&&|\|)/,
  }),
  shellRule({
    id: "SG-SH-005",
    severity: "high",
    title: "Dynamic code execution (eval / child_process shell)",
    description: "Uses dynamic execution primitives that risk command or code injection with untrusted inputs.",
    remediation: "Use safe argument-array execution (execFile/spawn with shell: false) and avoid eval().",
    cwe: "CWE-95",
    pattern: /\b(?:eval\s*\(|new\s+Function\s*\(|exec\s*\([^)]*\$\{|shell\s*:\s*true|subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True)/,
  }),
  shellRule({
    id: "SG-SH-006",
    severity: "medium",
    title: "World-writable permission grant (chmod 777)",
    description: "Grants read, write, and execute permissions to all local users.",
    remediation: "Use least-privilege permissions (e.g., chmod 700 or 600 for scripts/secrets).",
    cwe: "CWE-732",
    pattern: /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/,
  }),
];
