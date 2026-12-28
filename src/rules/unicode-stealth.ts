import { truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060\uFEFF]/;
const BIDI_CONTROL_RE = /[\u202A-\u202E\u2066-\u2069]/;

export const UNICODE_STEALTH_RULES: readonly SecurityRule[] = [
  {
    id: "SG-UNI-001",
    category: "unicode-stealth",
    severity: "high",
    title: "Zero-width / invisible Unicode character",
    description: "Invisible characters can hide prompt-injection payloads from human review.",
    remediation: "Strip invisible zero-width Unicode characters and re-review the affected line.",
    cwe: "CWE-116",
    check(ctx: FileContext): Finding[] {
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i += 1) {
        const line = ctx.lines[i] ?? "";
        const match = ZERO_WIDTH_RE.exec(line);
        if (!match) continue;
        // Allow standard UTF-8 BOM only at start of file line 1 col 1.
        if (i === 0 && match.index === 0 && match[0] === "\uFEFF") continue;
        findings.push({
          ruleId: "SG-UNI-001",
          category: "unicode-stealth",
          severity: "high",
          title: "Zero-width / invisible Unicode character",
          message: `Found invisible Unicode code point U+${match[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}.`,
          remediation: "Strip invisible zero-width Unicode characters and re-review the affected line.",
          file: ctx.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: truncateSnippet(line.replace(/[\u200B-\u200F\u2060\uFEFF]/g, "[ZW]")),
          cwe: "CWE-116",
        });
      }
      return findings;
    },
  },
  {
    id: "SG-UNI-002",
    category: "unicode-stealth",
    severity: "critical",
    title: "Bidirectional Unicode control (Trojan Source)",
    description: "Bidi override characters can visually reorder code or instructions to deceive reviewers.",
    remediation: "Remove all bidirectional control characters (U+202A–U+202E, U+2066–U+2069).",
    cwe: "CWE-451",
    check(ctx: FileContext): Finding[] {
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i += 1) {
        const line = ctx.lines[i] ?? "";
        const match = BIDI_CONTROL_RE.exec(line);
        if (!match) continue;
        findings.push({
          ruleId: "SG-UNI-002",
          category: "unicode-stealth",
          severity: "critical",
          title: "Bidirectional Unicode control (Trojan Source)",
          message: `Found bidi control code point U+${match[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}.`,
          remediation: "Remove all bidirectional control characters (U+202A–U+202E, U+2066–U+2069).",
          file: ctx.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: truncateSnippet(line.replace(/[\u202A-\u202E\u2066-\u2069]/g, "[BIDI]")),
          cwe: "CWE-451",
        });
      }
      return findings;
    },
  },
];
