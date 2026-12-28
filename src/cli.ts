#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { APP_VERSION, isAtOrAboveSeverity, parseSeverity } from "./constants.js";
import { formatJsonReport } from "./reporters/json.js";
import { formatMarkdownReport } from "./reporters/markdown.js";
import { formatSarifReport } from "./reporters/sarif.js";
import { formatTextReport } from "./reporters/text.js";
import { ALL_RULES } from "./rules/index.js";
import { scanTarget } from "./scanner.js";
import type { OutputFormat, ScanReport, Severity } from "./types.js";

interface CliArgs {
  command: "scan" | "rules" | "help" | "version";
  target: string;
  format: OutputFormat;
  failOn: Severity;
  outputPath: string | null;
  exclude: string[];
  enableRules: string[];
  disableRules: string[];
}

const VALID_FORMATS = new Set<OutputFormat>(["text", "json", "markdown", "sarif"]);

function helpText(): string {
  return `skillguard v${APP_VERSION} — Static security scanner for AI agent skills & MCP configs

Usage:
  skillguard scan [path] [options]
  skillguard rules
  skillguard --help | --version

Options:
  --format <text|json|markdown|sarif>  Output format (default: text)
  --fail-on <critical|high|medium|low> Exit 1 if findings >= threshold (default: high)
  --output <file>                      Write report to file instead of stdout
  --exclude <path>                     Exclude path or directory name (repeatable)
  --enable-rule <ID>                   Only run specified rule ID(s) (repeatable)
  --disable-rule <ID>                  Skip specified rule ID(s) (repeatable)
  -h, --help                           Show this help text
  -v, --version                        Show version
`;
}

function parseCliArgs(argv: readonly string[]): CliArgs {
  const result: CliArgs = {
    command: "scan",
    target: ".",
    format: "text",
    failOn: "high",
    outputPath: null,
    exclude: [],
    enableRules: [],
    disableRules: [],
  };

  if (argv.length === 0) {
    return result;
  }

  let idx = 0;
  const first = argv[0];
  if (first === "--help" || first === "-h" || first === "help") {
    return { ...result, command: "help" };
  }
  if (first === "--version" || first === "-v" || first === "version") {
    return { ...result, command: "version" };
  }
  if (first === "rules") {
    return { ...result, command: "rules" };
  }
  if (first === "scan") {
    idx = 1;
  }

  let targetSet = false;
  while (idx < argv.length) {
    const arg = argv[idx] ?? "";
    const next = (): string => {
      idx += 1;
      const val = argv[idx];
      if (val === undefined) {
        throw new Error(`Missing value for option: ${arg}`);
      }
      return val;
    };

    if (arg === "-h" || arg === "--help") {
      return { ...result, command: "help" };
    }
    if (arg === "-v" || arg === "--version") {
      return { ...result, command: "version" };
    }
    if (arg === "--format") {
      const raw = next().toLowerCase() as OutputFormat;
      if (!VALID_FORMATS.has(raw)) {
        throw new Error(`Invalid format "${raw}". Expected one of: text, json, markdown, sarif.`);
      }
      result.format = raw;
    } else if (arg === "--fail-on") {
      const parsed = parseSeverity(next());
      if (!parsed) {
        throw new Error("Invalid --fail-on value. Expected: critical, high, medium, or low.");
      }
      result.failOn = parsed;
    } else if (arg === "--output") {
      result.outputPath = next();
    } else if (arg === "--exclude") {
      result.exclude.push(next());
    } else if (arg === "--enable-rule") {
      result.enableRules.push(next());
    } else if (arg === "--disable-rule") {
      result.disableRules.push(next());
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!targetSet) {
      result.target = arg;
      targetSet = true;
    } else {
      throw new Error(`Unexpected extra argument: ${arg}`);
    }
    idx += 1;
  }

  return result;
}

function renderReport(report: ScanReport, format: OutputFormat): string {
  switch (format) {
    case "json":
      return formatJsonReport(report);
    case "markdown":
      return formatMarkdownReport(report);
    case "sarif":
      return formatSarifReport(report);
    case "text":
    default:
      return formatTextReport(report);
  }
}

export function runCli(argv: readonly string[]): number {
  let args: CliArgs;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`skillguard error: ${message}\n`);
    return 2;
  }

  if (args.command === "help") {
    process.stdout.write(helpText());
    return 0;
  }
  if (args.command === "version") {
    process.stdout.write(`${APP_VERSION}\n`);
    return 0;
  }
  if (args.command === "rules") {
    const lines = ALL_RULES.map(
      (r) => `${r.id.padEnd(11, " ")} ${r.severity.toUpperCase().padEnd(8, " ")} ${r.category.padEnd(18, " ")} ${r.title}`,
    );
    process.stdout.write(`${lines.join("\n")}\n`);
    return 0;
  }

  let report: ScanReport;
  try {
    report = scanTarget({
      target: args.target,
      exclude: args.exclude,
      ...(args.enableRules.length > 0 ? { enabledRuleIds: args.enableRules } : {}),
      ...(args.disableRules.length > 0 ? { disabledRuleIds: args.disableRules } : {}),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`skillguard error: ${message}\n`);
    return 2;
  }

  const output = renderReport(report, args.format);
  if (args.outputPath) {
    const absOut = path.resolve(args.outputPath);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, output, "utf8");
  } else {
    process.stdout.write(output);
  }

  const hasBlocking = report.findings.some((f) => isAtOrAboveSeverity(f.severity, args.failOn));
  return hasBlocking ? 1 : 0;
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]).endsWith(`${path.sep}cli.js`);

if (invokedDirectly) {
  process.exitCode = runCli(process.argv.slice(2));
}
