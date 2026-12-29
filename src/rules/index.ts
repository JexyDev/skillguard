import type { SecurityRule } from "../types.js";
import { DATA_EXFIL_RULES } from "./data-exfil.js";
import { GITHUB_ACTIONS_RULES } from "./github-actions.js";
import { HYGIENE_RULES } from "./hygiene.js";
import { MCP_CONFIG_RULES } from "./mcp-config.js";
import { PROMPT_INJECTION_RULES } from "./prompt-injection.js";
import { SECRET_RULES } from "./secrets.js";
import { SHELL_EXEC_RULES } from "./shell-exec.js";
import { UNICODE_STEALTH_RULES } from "./unicode-stealth.js";

export const ALL_RULES: readonly SecurityRule[] = [
  ...PROMPT_INJECTION_RULES,
  ...UNICODE_STEALTH_RULES,
  ...SHELL_EXEC_RULES,
  ...SECRET_RULES,
  ...DATA_EXFIL_RULES,
  ...MCP_CONFIG_RULES,
  ...GITHUB_ACTIONS_RULES,
  ...HYGIENE_RULES,
];

export function selectRules(
  enabledRuleIds?: readonly string[],
  disabledRuleIds?: readonly string[],
): SecurityRule[] {
  const enabledSet = enabledRuleIds?.length
    ? new Set(enabledRuleIds.map((id) => id.trim().toUpperCase()))
    : null;
  const disabledSet = disabledRuleIds?.length
    ? new Set(disabledRuleIds.map((id) => id.trim().toUpperCase()))
    : new Set<string>();

  return ALL_RULES.filter((rule) => {
    const id = rule.id.toUpperCase();
    if (enabledSet && !enabledSet.has(id)) return false;
    if (disabledSet.has(id)) return false;
    return true;
  });
}
