import type { Severity } from "./types.js";

export const APP_VERSION = "1.1.0";
export const TOOL_NAME = "skillguard";
export const TOOL_URI = "https://github.com/JexyDev/skillguard";
export const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
export const DEFAULT_MAX_FILE_SIZE_BYTES = 1_048_576; // 1 MiB

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const SEVERITY_WEIGHT: Readonly<Record<Severity, number>> = {
  low: 3,
  medium: 10,
  high: 25,
  critical: 40,
};

export const DEFAULT_IGNORE_DIRS: ReadonlySet<string> = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "target",
  ".next",
  ".venv",
  "__pycache__",
  "vendor",
]);

export const SCANNABLE_EXTENSIONS: ReadonlySet<string> = new Set([
  ".md",
  ".mdx",
  ".txt",
  ".json",
  ".jsonc",
  ".yaml",
  ".yml",
  ".toml",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".mts",
  ".cts",
  ".py",
]);

export const MCP_CONFIG_FILENAMES: ReadonlySet<string> = new Set([
  "mcp.json",
  ".mcp.json",
  "claude_desktop_config.json",
  "settings.json",
  "mcp_config.json",
]);

export function parseSeverity(value: string): Severity | null {
  const lowered = value.trim().toLowerCase();
  if (lowered === "critical" || lowered === "high" || lowered === "medium" || lowered === "low") {
    return lowered;
  }
  return null;
}

export function isAtOrAboveSeverity(actual: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[actual] >= SEVERITY_RANK[threshold];
}

export function truncateSnippet(raw: string, maxLength = 120): string {
  const normalized = raw.replace(/\r/g, "").trim();
  if (normalized.length <= maxLength) {
    return normalized;
  }
  return `${normalized.slice(0, maxLength - 1)}…`;
}

export function maskSecret(raw: string): string {
  if (raw.length <= 8) return "***";
  return `${raw.slice(0, 4)}…${raw.slice(-3)}`;
}

export function calculateShannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
