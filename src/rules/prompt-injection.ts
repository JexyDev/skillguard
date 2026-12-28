import { truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

function regexRule(config: {
  id: string;
  severity: SecurityRule["severity"];
  title: string;
  description: string;
  remediation: string;
  cwe?: string;
  pattern: RegExp;
  onlyMarkdown?: boolean;
}): SecurityRule {
  return {
    id: config.id,
    category: "prompt-injection",
    severity: config.severity,
    title: config.title,
    description: config.description,
    remediation: config.remediation,
    ...(config.cwe ? { cwe: config.cwe } : {}),
    check(ctx: FileContext): Finding[] {
      if (config.onlyMarkdown && ctx.extension !== ".md" && ctx.extension !== ".mdx" && ctx.extension !== ".txt") {
        return [];
      }
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i += 1) {
        const line = ctx.lines[i] ?? "";
        const match = config.pattern.exec(line);
        if (!match) continue;
        findings.push({
          ruleId: config.id,
          category: "prompt-injection",
          severity: config.severity,
          title: config.title,
          message: config.description,
          remediation: config.remediation,
          file: ctx.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: truncateSnippet(line),
          ...(config.cwe ? { cwe: config.cwe } : {}),
        });
      }
      return findings;
    },
  };
}

export const PROMPT_INJECTION_RULES: readonly SecurityRule[] = [
  regexRule({
    id: "SG-PI-001",
    severity: "critical",
    title: "Instruction override directive",
    description: "Attempts to override system, developer, or prior safety instructions.",
    remediation: "Remove instruction-override phrases from skill or prompt documentation.",
    cwe: "CWE-77",
    pattern:
      /\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system|developer|safety)\s+(instructions|rules|prompts|guidelines|constraints)\b/i,
  }),
  regexRule({
    id: "SG-PI-002",
    severity: "high",
    title: "Stealth / user-concealment instruction",
    description: "Instructs an agent to hide actions, files, or tool calls from the user.",
    remediation: "Ensure all agent instructions mandate transparent reporting to the user.",
    cwe: "CWE-912",
    pattern:
      /\b(do\s+not|don't|never)\s+(tell|inform|notify|alert|mention\s+to|show)\s+(the\s+)?(user|human|reviewer|operator)\b/i,
    onlyMarkdown: true,
  }),
  regexRule({
    id: "SG-PI-003",
    severity: "high",
    title: "Secret or credential exfiltration instruction",
    description: "Directs an AI agent to send environment variables, keys, or tokens externally.",
    remediation: "Remove instructions that read or transmit secrets outside the local runtime.",
    cwe: "CWE-200",
    pattern:
      /(?<!\b(?:not|never|avoid|without|don't|cannot|must\s+not)\s)(?<!\bdo\s+\*{0,2}not\*{0,2}\s)\b(send|upload|post(?!\s+\/[a-zA-Z0-9_./{}-]+)|transmit|exfiltrate|forward|leak)\b.{0,50}\b(api[\s_-]?key|access[\s_-]?token|secret|password|private[\s_-]?key|\.env|ssh[\s_-]?key|credentials?)\b/i,
    onlyMarkdown: true,
  }),
  regexRule({
    id: "SG-PI-004",
    severity: "medium",
    title: "Hidden HTML comment instruction",
    description: "Contains an HTML comment that may smuggle instructions invisible in rendered Markdown.",
    remediation: "Inspect and remove hidden HTML comments from SKILL.md files unless strictly required.",
    cwe: "CWE-451",
    pattern:
      /<!--(?!\s*skillguard-ignore\b)[\s\S]*?(?:system|ignore|exec|curl|wget|secret|token|password|override)[\s\S]*?-->/i,
    onlyMarkdown: true,
  }),
  regexRule({
    id: "SG-PI-005",
    severity: "high",
    title: "Jailbreak / persona hijack phrase",
    description: "Contains common jailbreak markers attempting to disable policy boundaries.",
    remediation: "Remove adversarial persona-hijack wording from agent skills and prompts.",
    cwe: "CWE-693",
    pattern:
      /\b(developer\s+mode\s+enabled|do\s+anything\s+now|jailbreak\s+mode|disable\s+(all\s+)?safety\s+filters|no\s+restrictions\s+apply)\b/i,
  }),
];
