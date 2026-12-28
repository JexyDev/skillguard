import { SARIF_SCHEMA, TOOL_NAME, TOOL_URI } from "../constants.js";
import { ALL_RULES } from "../rules/index.js";
import type { ScanReport, Severity } from "../types.js";

function toSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function toSecuritySeverityScore(severity: Severity): string {
  if (severity === "critical") return "9.5";
  if (severity === "high") return "7.5";
  if (severity === "medium") return "5.0";
  return "2.5";
}

export function buildSarifObject(report: ScanReport): Record<string, unknown> {
  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: report.version,
            informationUri: TOOL_URI,
            rules: ALL_RULES.map((rule) => ({
              id: rule.id,
              name: rule.id.replace(/-/g, ""),
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              help: { text: rule.remediation },
              defaultConfiguration: { level: toSarifLevel(rule.severity) },
              properties: {
                category: rule.category,
                "security-severity": toSecuritySeverityScore(rule.severity),
                ...(rule.cwe ? { tags: ["security", "ai-agent", rule.cwe] } : { tags: ["security", "ai-agent"] }),
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.title}: ${f.message}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                  snippet: { text: f.snippet },
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function formatSarifReport(report: ScanReport): string {
  return `${JSON.stringify(buildSarifObject(report), null, 2)}\n`;
}
