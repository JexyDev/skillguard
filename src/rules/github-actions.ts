import { truncateSnippet } from "../constants.js";
import type { FileContext, Finding, SecurityRule } from "../types.js";

const COMMIT_SHA_RE = /^[0-9a-f]{40}$/i;
const USES_RE = /^\s*(?:-\s*)?uses\s*:\s*["']?([^"'\s#]+)["']?/;
const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*(?:github\.head_ref|github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[[^\]]+\]\.message|pages\[[^\]]+\]\.page_name))\s*\}\}/i;

function isWorkflowFile(ctx: FileContext): boolean {
  if (ctx.extension !== ".yml" && ctx.extension !== ".yaml") return false;
  const rel = ctx.relativePath.replace(/\\/g, "/").toLowerCase();
  const abs = ctx.absolutePath.replace(/\\/g, "/").toLowerCase();
  return (
    rel.startsWith(".github/workflows/") ||
    rel.includes("/.github/workflows/") ||
    abs.includes("/.github/workflows/")
  );
}

function isActionManifest(ctx: FileContext): boolean {
  const lower = ctx.fileName.toLowerCase();
  return lower === "action.yml" || lower === "action.yaml";
}

function isGithubActionsFile(ctx: FileContext): boolean {
  return isWorkflowFile(ctx) || isActionManifest(ctx);
}

function isCommentLine(line: string): boolean {
  return /^\s*#/.test(line);
}

function checkUnpinnedActions(ctx: FileContext): Finding[] {
  if (!isGithubActionsFile(ctx)) return [];
  const findings: Finding[] = [];
  for (let i = 0; i < ctx.lines.length; i += 1) {
    const line = ctx.lines[i] ?? "";
    if (isCommentLine(line)) continue;
    const match = USES_RE.exec(line);
    if (!match?.[1]) continue;
    const spec = match[1];
    if (spec.startsWith("./") || spec.startsWith("docker://")) continue;
    const atIdx = spec.lastIndexOf("@");
    const ref = atIdx > 0 ? spec.slice(atIdx + 1) : "";
    if (COMMIT_SHA_RE.test(ref)) continue;
    findings.push({
      ruleId: "SG-GHA-001",
      category: "github-actions",
      severity: "medium",
      title: "Unpinned third-party GitHub Action",
      message: `Action "${spec}" is not pinned to a full 40-character commit SHA.`,
      remediation: "Pin third-party actions to an immutable 40-char commit SHA with a version comment (e.g., @<sha> # v4).",
      file: ctx.relativePath,
      line: i + 1,
      column: match.index + 1,
      snippet: truncateSnippet(line),
      cwe: "CWE-829",
    });
  }
  return findings;
}

function checkPullRequestTargetCheckout(ctx: FileContext): Finding[] {
  if (!isWorkflowFile(ctx)) return [];
  let triggerLine = 0;
  for (let i = 0; i < ctx.lines.length; i += 1) {
    const line = ctx.lines[i] ?? "";
    if (isCommentLine(line)) continue;
    if (/^\s*pull_request_target\s*:/.test(line) || /\bpull_request_target\b/.test(line) && /^\s*on\s*:/.test(line)) {
      triggerLine = i + 1;
      break;
    }
  }
  if (triggerLine === 0) return [];

  const nonComment = ctx.lines.filter((l) => !isCommentLine(l)).join("\n");
  if (!/actions\/checkout\b/.test(nonComment)) return [];

  const untrustedRefRe = /\bref\s*:\s*["']?\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/i;
  for (let i = 0; i < ctx.lines.length; i += 1) {
    const line = ctx.lines[i] ?? "";
    if (isCommentLine(line)) continue;
    if (untrustedRefRe.test(line)) {
      return [
        {
          ruleId: "SG-GHA-002",
          category: "github-actions",
          severity: "critical",
          title: "pull_request_target checks out untrusted PR head",
          message: `Workflow triggered on pull_request_target (line ${triggerLine}) checks out untrusted PR head ref/SHA.`,
          remediation: "Use `pull_request` for untrusted code, or never check out PR head inside a privileged `pull_request_target` workflow.",
          file: ctx.relativePath,
          line: i + 1,
          column: 1,
          snippet: truncateSnippet(line),
          cwe: "CWE-829",
        },
      ];
    }
  }
  return [];
}

function checkScriptInjection(ctx: FileContext): Finding[] {
  if (!isGithubActionsFile(ctx)) return [];
  const findings: Finding[] = [];
  let inRunBlock = false;
  let runIndent = 0;

  for (let i = 0; i < ctx.lines.length; i += 1) {
    const line = ctx.lines[i] ?? "";
    if (isCommentLine(line)) continue;
    const indent = line.search(/\S/);
    if (indent === -1) continue;

    const runMatch = /^(\s*)(?:-\s*)?run\s*:\s*(.*)$/.exec(line);
    if (runMatch) {
      const value = (runMatch[2] ?? "").trim();
      if (value === "|" || value === "|-" || value === "|+" || value === ">" || value === ">-" || value === ">+") {
        inRunBlock = true;
        runIndent = indent;
        continue;
      }
      inRunBlock = false;
      const expr = UNTRUSTED_EXPR_RE.exec(value);
      if (expr) {
        findings.push({
          ruleId: "SG-GHA-003",
          category: "github-actions",
          severity: "high",
          title: "GitHub Actions script injection in run step",
          message: `Untrusted expression "${expr[0]}" is interpolated directly into a shell command.`,
          remediation: "Pass untrusted event values through step `env:` variables and reference them as double-quoted shell vars (e.g., \"$VALUE\").",
          file: ctx.relativePath,
          line: i + 1,
          column: Math.max(1, line.indexOf(expr[0]) + 1),
          snippet: truncateSnippet(line),
          cwe: "CWE-78",
        });
      }
      continue;
    }

    if (inRunBlock) {
      if (indent <= runIndent) {
        inRunBlock = false;
      } else {
        const expr = UNTRUSTED_EXPR_RE.exec(line);
        if (expr) {
          findings.push({
            ruleId: "SG-GHA-003",
            category: "github-actions",
            severity: "high",
            title: "GitHub Actions script injection in run step",
            message: `Untrusted expression "${expr[0]}" is interpolated directly into a shell command.`,
            remediation: "Pass untrusted event values through step `env:` variables and reference them as double-quoted shell vars (e.g., \"$VALUE\").",
            file: ctx.relativePath,
            line: i + 1,
            column: Math.max(1, expr.index + 1),
            snippet: truncateSnippet(line),
            cwe: "CWE-78",
          });
        }
      }
    }
  }
  return findings;
}

function checkWriteAllPermissions(ctx: FileContext): Finding[] {
  if (!isWorkflowFile(ctx)) return [];
  const findings: Finding[] = [];
  for (let i = 0; i < ctx.lines.length; i += 1) {
    const line = ctx.lines[i] ?? "";
    if (isCommentLine(line)) continue;
    const match = /^\s*permissions\s*:\s*["']?write-all["']?\s*(?:#.*)?$/i.exec(line);
    if (!match) continue;
    findings.push({
      ruleId: "SG-GHA-004",
      category: "github-actions",
      severity: "high",
      title: "Overly permissive GitHub token (write-all)",
      message: "Workflow grants write-all permissions to GITHUB_TOKEN.",
      remediation: "Declare least-privilege scopes explicitly (e.g., `permissions: { contents: read }`).",
      file: ctx.relativePath,
      line: i + 1,
      column: 1,
      snippet: truncateSnippet(line),
      cwe: "CWE-250",
    });
  }
  return findings;
}

function checkMissingPermissions(ctx: FileContext): Finding[] {
  if (!isWorkflowFile(ctx)) return [];
  const hasPermissions = ctx.lines.some((line) => !isCommentLine(line) && /^\s*permissions\s*:/.test(line));
  if (hasPermissions) return [];
  return [
    {
      ruleId: "SG-GHA-005",
      category: "github-actions",
      severity: "low",
      title: "Workflow missing explicit permissions block",
      message: "Workflow relies on repository default GITHUB_TOKEN permissions instead of explicit least-privilege scopes.",
      remediation: "Add a top-level `permissions: { contents: read }` block and grant write scopes only per job as needed.",
      file: ctx.relativePath,
      line: 1,
      column: 1,
      snippet: truncateSnippet(ctx.lines[0] ?? ""),
      cwe: "CWE-250",
    },
  ];
}

export const GITHUB_ACTIONS_RULES: readonly SecurityRule[] = [
  {
    id: "SG-GHA-001",
    category: "github-actions",
    severity: "medium",
    title: "Unpinned third-party GitHub Action",
    description: "References a mutable tag or branch instead of a full 40-char commit SHA.",
    remediation: "Pin actions to an immutable 40-char commit SHA with a version comment.",
    cwe: "CWE-829",
    check: checkUnpinnedActions,
  },
  {
    id: "SG-GHA-002",
    category: "github-actions",
    severity: "critical",
    title: "pull_request_target checks out untrusted PR head",
    description: "Privileged pull_request_target workflow checks out untrusted PR head code.",
    remediation: "Switch to `pull_request` or avoid checking out untrusted PR head refs.",
    cwe: "CWE-829",
    check: checkPullRequestTargetCheckout,
  },
  {
    id: "SG-GHA-003",
    category: "github-actions",
    severity: "high",
    title: "GitHub Actions script injection in run step",
    description: "Interpolates untrusted github.event fields directly into a shell command.",
    remediation: "Bind untrusted expressions via `env:` and reference them quoted in shell.",
    cwe: "CWE-78",
    check: checkScriptInjection,
  },
  {
    id: "SG-GHA-004",
    category: "github-actions",
    severity: "high",
    title: "Overly permissive GitHub token (write-all)",
    description: "Grants write-all permissions to GITHUB_TOKEN.",
    remediation: "Replace `write-all` with minimal explicit read/write scopes.",
    cwe: "CWE-250",
    check: checkWriteAllPermissions,
  },
  {
    id: "SG-GHA-005",
    category: "github-actions",
    severity: "low",
    title: "Workflow missing explicit permissions block",
    description: "Omits explicit GITHUB_TOKEN permissions declaration.",
    remediation: "Add top-level `permissions: { contents: read }`.",
    cwe: "CWE-250",
    check: checkMissingPermissions,
  },
];
