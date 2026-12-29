export type Severity = "critical" | "high" | "medium" | "low";

export type RuleCategory =
  | "prompt-injection"
  | "unicode-stealth"
  | "shell-exec"
  | "secrets"
  | "data-exfiltration"
  | "mcp-config"
  | "github-actions"
  | "hygiene";

export type OutputFormat = "text" | "json" | "markdown" | "sarif";

export interface Finding {
  readonly ruleId: string;
  readonly category: RuleCategory;
  readonly severity: Severity;
  readonly title: string;
  readonly message: string;
  readonly remediation: string;
  readonly file: string;
  readonly line: number;
  readonly column: number;
  readonly snippet: string;
  readonly cwe?: string;
}

export interface FileContext {
  readonly absolutePath: string;
  readonly relativePath: string;
  readonly fileName: string;
  readonly extension: string;
  readonly content: string;
  readonly lines: readonly string[];
}

export interface SecurityRule {
  readonly id: string;
  readonly category: RuleCategory;
  readonly severity: Severity;
  readonly title: string;
  readonly description: string;
  readonly remediation: string;
  readonly cwe?: string;
  check(ctx: FileContext): Finding[];
}

export interface SeveritySummary {
  readonly critical: number;
  readonly high: number;
  readonly medium: number;
  readonly low: number;
  readonly total: number;
}

export interface ScanReport {
  readonly tool: "skillguard";
  readonly version: string;
  readonly target: string;
  readonly scannedAt: string;
  readonly filesScanned: number;
  readonly filesSkipped: number;
  readonly suppressedCount: number;
  readonly riskScore: number;
  readonly summary: SeveritySummary;
  readonly findings: Finding[];
}

export interface ScanOptions {
  readonly target: string;
  readonly exclude?: readonly string[];
  readonly enabledRuleIds?: readonly string[];
  readonly disabledRuleIds?: readonly string[];
  readonly maxFileSizeBytes?: number;
}
