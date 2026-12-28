import { truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

function parseFrontmatter(content: string): string | null {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(content);
  return match?.[1] ?? null;
}

export const HYGIENE_RULES: readonly SecurityRule[] = [
  {
    id: "SG-HYG-001",
    category: "hygiene",
    severity: "low",
    title: "SKILL.md missing YAML frontmatter metadata",
    description: "SKILL.md lacks YAML frontmatter defining required name and description fields.",
    remediation: "Add frontmatter with `name:` and `description:` at the top of SKILL.md.",
    check(ctx: FileContext): Finding[] {
      if (ctx.fileName.toLowerCase() !== "skill.md") return [];
      const fm = parseFrontmatter(ctx.content);
      if (fm === null) {
        return [
          {
            ruleId: "SG-HYG-001",
            category: "hygiene",
            severity: "low",
            title: "SKILL.md missing YAML frontmatter metadata",
            message: "SKILL.md does not begin with a YAML frontmatter block (`---`).",
            remediation: "Add frontmatter with `name:` and `description:` at the top of SKILL.md.",
            file: ctx.relativePath,
            line: 1,
            column: 1,
            snippet: truncateSnippet(ctx.lines[0] ?? ""),
          },
        ];
      }
      const missing: string[] = [];
      if (!/^name\s*:/m.test(fm)) missing.push("name");
      if (!/^description\s*:/m.test(fm)) missing.push("description");
      if (missing.length === 0) return [];
      return [
        {
          ruleId: "SG-HYG-001",
          category: "hygiene",
          severity: "low",
          title: "SKILL.md missing YAML frontmatter metadata",
          message: `SKILL.md frontmatter is missing field(s): ${missing.join(", ")}.`,
          remediation: "Define both `name:` and `description:` in the SKILL.md YAML frontmatter.",
          file: ctx.relativePath,
          line: 1,
          column: 1,
          snippet: truncateSnippet(ctx.lines[0] ?? "---"),
        },
      ];
    },
  },
];
