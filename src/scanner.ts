import fs from "node:fs";
import path from "node:path";
import {
  APP_VERSION,
  DEFAULT_IGNORE_DIRS,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  SCANNABLE_EXTENSIONS,
  SEVERITY_RANK,
  SEVERITY_WEIGHT,
} from "./constants.js";
import { isFindingSuppressed, shouldExcludeRelativePath } from "./ignore.js";
import { selectRules } from "./rules/index.js";
import type {
  FileContext,
  Finding,
  ScanOptions,
  ScanReport,
  SeveritySummary,
} from "./types.js";

function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLength = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLength; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function collectFiles(
  rootPath: string,
  currentPath: string,
  excludePatterns: readonly string[],
  out: string[],
  skipped: { count: number },
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(currentPath, { withFileTypes: true });
  } catch {
    skipped.count += 1;
    return;
  }

  for (const entry of entries) {
    // Avoid following symlinks to prevent traversal loops or escaping target root.
    if (entry.isSymbolicLink()) {
      skipped.count += 1;
      continue;
    }
    const fullPath = path.join(currentPath, entry.name);
    const relPath = path.relative(rootPath, fullPath).replace(/\\/g, "/");
    if (entry.isDirectory()) {
      if (DEFAULT_IGNORE_DIRS.has(entry.name) || shouldExcludeRelativePath(relPath, excludePatterns)) {
        continue;
      }
      collectFiles(rootPath, fullPath, excludePatterns, out, skipped);
      continue;
    }
    if (!entry.isFile()) continue;
    if (shouldExcludeRelativePath(relPath, excludePatterns)) {
      skipped.count += 1;
      continue;
    }
    const ext = path.extname(entry.name).toLowerCase();
    const lowerName = entry.name.toLowerCase();
    if (SCANNABLE_EXTENSIONS.has(ext) || lowerName === "skill.md" || lowerName === ".mcp.json") {
      out.push(fullPath);
    } else {
      skipped.count += 1;
    }
  }
}

function computeSummary(findings: readonly Finding[]): SeveritySummary {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  for (const f of findings) {
    if (f.severity === "critical") critical += 1;
    else if (f.severity === "high") high += 1;
    else if (f.severity === "medium") medium += 1;
    else low += 1;
  }
  return { critical, high, medium, low, total: findings.length };
}

function computeRiskScore(findings: readonly Finding[]): number {
  let total = 0;
  for (const f of findings) {
    total += SEVERITY_WEIGHT[f.severity];
  }
  return Math.min(100, total);
}

export function scanTarget(options: ScanOptions): ScanReport {
  const resolvedTarget = path.resolve(options.target);
  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Scan target does not exist: ${options.target}`);
  }
  const stat = fs.lstatSync(resolvedTarget);
  const rootDir = stat.isDirectory() ? resolvedTarget : path.dirname(resolvedTarget);
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;
  const excludePatterns = options.exclude ?? [];
  const rules = selectRules(options.enabledRuleIds, options.disabledRuleIds);

  const files: string[] = [];
  const skipped = { count: 0 };
  if (stat.isDirectory()) {
    collectFiles(rootDir, resolvedTarget, excludePatterns, files, skipped);
  } else if (stat.isFile()) {
    files.push(resolvedTarget);
  } else {
    throw new Error(`Scan target must be a regular file or directory: ${options.target}`);
  }

  files.sort();
  const findings: Finding[] = [];
  let filesScanned = 0;
  let suppressedCount = 0;

  for (const filePath of files) {
    let fileStat: fs.Stats;
    try {
      fileStat = fs.statSync(filePath);
    } catch {
      skipped.count += 1;
      continue;
    }
    if (fileStat.size > maxBytes) {
      skipped.count += 1;
      continue;
    }

    let buf: Buffer;
    try {
      buf = fs.readFileSync(filePath);
    } catch {
      skipped.count += 1;
      continue;
    }
    if (isBinaryBuffer(buf)) {
      skipped.count += 1;
      continue;
    }

    const content = buf.toString("utf8");
    const lines = content.split(/\r?\n/);
    const relativePath = path.relative(rootDir, filePath).replace(/\\/g, "/");
    const fileName = path.basename(filePath);
    const ctx: FileContext = {
      absolutePath: filePath,
      relativePath: relativePath || fileName,
      fileName,
      extension: path.extname(fileName).toLowerCase(),
      content,
      lines,
    };

    filesScanned += 1;
    for (const rule of rules) {
      const ruleFindings = rule.check(ctx);
      for (const finding of ruleFindings) {
        if (isFindingSuppressed(lines, finding.line, finding.ruleId)) {
          suppressedCount += 1;
          continue;
        }
        findings.push(finding);
      }
    }
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  return {
    tool: "skillguard",
    version: APP_VERSION,
    target: options.target,
    scannedAt: new Date().toISOString(),
    filesScanned,
    filesSkipped: skipped.count,
    suppressedCount,
    riskScore: computeRiskScore(findings),
    summary: computeSummary(findings),
    findings,
  };
}
