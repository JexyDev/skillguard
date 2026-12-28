import type { ScanReport, Severity } from "../types.js";

function severityTag(severity: Severity): string {
  return severity.toUpperCase().padEnd(8, " ");
}

export function formatTextReport(report: ScanReport): string {
  const lines: string[] = [
    `skillguard v${report.version} — scan report`,
    `Target      : ${report.target}`,
    `Files       : ${report.filesScanned} scanned, ${report.filesSkipped} skipped`,
    `Suppressed  : ${report.suppressedCount}`,
    `Risk Score  : ${report.riskScore}/100`,
    `Summary     : ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low (${report.summary.total} total)`,
  ];

  if (report.findings.length === 0) {
    lines.push("", "PASS — no security issues detected.");
    return `${lines.join("\n")}\n`;
  }

  lines.push("");
  for (const f of report.findings) {
    const cwe = f.cwe ? ` [${f.cwe}]` : "";
    lines.push(
      `${severityTag(f.severity)} ${f.ruleId}${cwe} ${f.file}:${f.line}:${f.column}`,
      `         ${f.title} — ${f.message}`,
      `         Snippet: ${f.snippet}`,
      `         Fix    : ${f.remediation}`,
      "",
    );
  }
  return `${lines.join("\n").trimEnd()}\n`;
}
