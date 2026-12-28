const IGNORE_DIRECTIVE_RE = /skillguard-ignore(?::\s*([A-Z0-9_,\s-]+))?/i;

export function isFindingSuppressed(
  lines: readonly string[],
  lineNumber: number,
  ruleId: string,
): boolean {
  const candidateIndexes = [lineNumber - 1, lineNumber - 2];
  for (const idx of candidateIndexes) {
    const line = lines[idx];
    if (!line) continue;
    const match = IGNORE_DIRECTIVE_RE.exec(line);
    if (!match) continue;
    const rawIds = match[1]?.trim();
    if (!rawIds || rawIds.toUpperCase() === "ALL") {
      return true;
    }
    const ids = rawIds
      .split(",")
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean);
    if (ids.includes(ruleId.toUpperCase())) {
      return true;
    }
  }
  return false;
}

export function shouldExcludeRelativePath(
  relativePath: string,
  excludePatterns: readonly string[],
): boolean {
  if (excludePatterns.length === 0) return false;
  const normalized = relativePath.replace(/\\/g, "/");
  const segments = normalized.split("/");
  for (const raw of excludePatterns) {
    const pattern = raw.replace(/\\/g, "/").replace(/^\.?\//, "").replace(/\/+$/, "");
    if (!pattern) continue;
    if (normalized === pattern || normalized.startsWith(`${pattern}/`)) {
      return true;
    }
    if (!pattern.includes("/") && segments.includes(pattern)) {
      return true;
    }
  }
  return false;
}
