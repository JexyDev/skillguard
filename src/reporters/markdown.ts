import type { ScanReport } from "../types.js";

function escapeCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [
    `## skillguard v${report.version} Security Report`,
    "",
    `- **Target:** \`${report.target}\``,
    `- **Files scanned:** ${report.filesScanned} (${report.filesSkipped} skipped, ${report.suppressedCount} suppressed)`,
    `- **Risk score:** **${report.riskScore}/100**`,
    `- **Findings:** ${report.summary.critical} critical · ${report.summary.high} high · ${report.summary.medium} medium · ${report.summary.low} low`,
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("No security issues detected.");
    return `${lines.join("\n")}\n`;
  }

  lines.push(
    "| Severity | Rule | Location | Issue | Remediation |",
    "| :--- | :--- | :--- | :--- | :--- |",
  );
  for (const f of report.findings) {
    lines.push(
      `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${escapeCell(f.file)}:${f.line}\` | ${escapeCell(f.title)} | ${escapeCell(f.remediation)} |`,
    );
  }
  return `${lines.join("\n")}\n`;
}
