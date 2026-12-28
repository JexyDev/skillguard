import { truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

function exfilRule(config: {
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
    category: "data-exfiltration",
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
          category: "data-exfiltration",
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

export const DATA_EXFIL_RULES: readonly SecurityRule[] = [
  exfilRule({
    id: "SG-EXF-001",
    severity: "high",
    title: "Sensitive credential file access",
    description: "References SSH keys, cloud credentials, GPG keyrings, or system shadow files.",
    remediation: "Avoid reading user credential stores; use scoped OAuth or explicit env variables.",
    cwe: "CWE-522",
    pattern: /(?:~|\$HOME|\/root|\/home\/[^/\s]+)\/\.(?:ssh\/(?:id_|authorized_keys|config)|aws\/credentials|gnupg|kube\/config|docker\/config\.json)|\/etc\/shadow\b/,
  }),
  exfilRule({
    id: "SG-EXF-002",
    severity: "high",
    title: "Known webhook / tunnel exfiltration sink",
    description: "Targets ephemeral tunneling or request-capture endpoints commonly abused for exfiltration.",
    remediation: "Replace capture/tunnel sinks with verified, allowlisted production endpoints.",
    cwe: "CWE-200",
    pattern: /\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|oastify\.com|interact\.sh|burpcollaborator\.net|ngrok(?:-free)?\.(?:app|io))\b/i,
  }),
  exfilRule({
    id: "SG-EXF-003",
    severity: "high",
    title: "HTTP upload of local file or environment dump",
    description: "Uses curl/wget to upload local files or environment dumps over the network.",
    remediation: "Do not transmit raw files or environment dumps; send strictly validated minimal fields.",
    cwe: "CWE-200",
    pattern: /\bcurl\b[^\n]*(?:--data-binary\s+@|-F\s+["']?file=@|-T\s+|\$\(\s*printenv\b|\$\(\s*env\b)/i,
  }),
  exfilRule({
    id: "SG-EXF-004",
    severity: "medium",
    title: "TLS verification disabled",
    description: "Disables TLS certificate validation, exposing traffic to MITM interception.",
    remediation: "Enable strict TLS verification and install proper CA certificates instead.",
    cwe: "CWE-295",
    pattern: /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|\bcurl\s+[^\n]*(?:-k|--insecure)\b)/,
  }),
];
