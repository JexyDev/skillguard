import { calculateShannonEntropy, maskSecret, truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

function secretPatternRule(config: {
  id: string;
  severity: SecurityRule["severity"];
  title: string;
  description: string;
  pattern: RegExp;
}): SecurityRule {
  return {
    id: config.id,
    category: "secrets",
    severity: config.severity,
    title: config.title,
    description: config.description,
    remediation: "Remove the hardcoded credential, rotate it immediately, and load via env/vault.",
    cwe: "CWE-798",
    check(ctx: FileContext): Finding[] {
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i += 1) {
        const line = ctx.lines[i] ?? "";
        const match = config.pattern.exec(line);
        if (!match) continue;
        findings.push({
          ruleId: config.id,
          category: "secrets",
          severity: config.severity,
          title: config.title,
          message: `${config.description} (${maskSecret(match[0])})`,
          remediation: "Remove the hardcoded credential, rotate it immediately, and load via env/vault.",
          file: ctx.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: truncateSnippet(line.replace(match[0], `[REDACTED:${config.id}]`)),
          cwe: "CWE-798",
        });
      }
      return findings;
    },
  };
}

const HIGH_ENTROPY_TOKEN_RE = /\b[A-Za-z0-9+/=_-]{36,256}\b/g;
const SECRET_CONTEXT_RE = /(api[_-]?key|secret|token|password|credential|auth)/i;

function isLikelySecretToken(token: string): boolean {
  if (/^[0-9a-fA-F-]+$/.test(token)) return false; // pure hex digest / UUID
  if (token.includes("[REDACTED")) return false;
  if (!(/[a-z]/.test(token) && /[A-Z]/.test(token) && /\d/.test(token))) return false;
  return calculateShannonEntropy(token) >= 4.3;
}

export const SECRET_RULES: readonly SecurityRule[] = [
  secretPatternRule({
    id: "SG-SEC-001",
    severity: "critical",
    title: "AWS access key detected",
    description: "Hardcoded AWS IAM/STS access key ID detected.",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  }),
  secretPatternRule({
    id: "SG-SEC-002",
    severity: "critical",
    title: "OpenAI / Anthropic API key detected",
    description: "Hardcoded LLM provider API key detected.",
    pattern: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b/,
  }),
  secretPatternRule({
    id: "SG-SEC-003",
    severity: "critical",
    title: "GitHub personal or app token detected",
    description: "Hardcoded GitHub token detected.",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
  }),
  secretPatternRule({
    id: "SG-SEC-004",
    severity: "critical",
    title: "Private key block detected",
    description: "Embedded PEM private key material detected.",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
  }),
  secretPatternRule({
    id: "SG-SEC-005",
    severity: "high",
    title: "JWT bearer token detected",
    description: "Hardcoded signed JSON Web Token detected.",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  }),
  {
    id: "SG-SEC-006",
    category: "secrets",
    severity: "high",
    title: "High-entropy credential literal",
    description: "Potential unknown secret token with high Shannon entropy in a sensitive context.",
    remediation: "Verify whether this string is a credential; move real secrets to a vault or env var.",
    cwe: "CWE-798",
    check(ctx: FileContext): Finding[] {
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i += 1) {
        const line = ctx.lines[i] ?? "";
        if (!SECRET_CONTEXT_RE.test(line)) continue;
        HIGH_ENTROPY_TOKEN_RE.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = HIGH_ENTROPY_TOKEN_RE.exec(line)) !== null) {
          const token = match[0];
          const before = line.slice(Math.max(0, match.index - 64), match.index);
          if (/https?:\/\/[^\s?#]*$/.test(before)) continue;
          if (!isLikelySecretToken(token)) continue;
          findings.push({
            ruleId: "SG-SEC-006",
            category: "secrets",
            severity: "high",
            title: "High-entropy credential literal",
            message: `High-entropy string (${maskSecret(token)}) near credential keyword.`,
            remediation: "Verify whether this string is a credential; move real secrets to a vault or env var.",
            file: ctx.relativePath,
            line: i + 1,
            column: match.index + 1,
            snippet: truncateSnippet(line.replace(token, "[REDACTED:SG-SEC-006]")),
            cwe: "CWE-798",
          });
        }
      }
      return findings;
    },
  },
];
