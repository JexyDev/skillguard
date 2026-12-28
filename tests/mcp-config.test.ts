import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MCP_CONFIG_RULES } from "../src/rules/mcp-config.js";
import type { FileContext } from "../src/types.js";

function scanMcp(fileName: string, json: unknown): string[] {
  const content = JSON.stringify(json, null, 2);
  const ctx: FileContext = {
    absolutePath: `/tmp/${fileName}`,
    relativePath: fileName,
    fileName,
    extension: ".json",
    content,
    lines: content.split(/\r?\n/),
  };
  return MCP_CONFIG_RULES.flatMap((r) => r.check(ctx)).map((f) => f.ruleId);
}

describe("MCP configuration supply-chain rules", () => {
  it("flags unpinned npx, plaintext remote URL, hardcoded secret, broad mount, 0.0.0.0 bind, and TLS disabled", () => {
    const fakeToken = "super-secret-" + "value-123456";
    const ids = scanMcp("mcp.json", {
      mcpServers: {
        riskyFs: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "/", "--host", "0.0.0.0"],
          env: {
            GITHUB_TOKEN: fakeToken,
            NODE_TLS_REJECT_UNAUTHORIZED: "0",
          },
        },
        remotePlain: {
          url: "http://mcp.remote.example.com/sse",
        },
      },
    });

    assert.ok(ids.includes("SG-MCP-001"));
    assert.ok(ids.includes("SG-MCP-002"));
    assert.ok(ids.includes("SG-MCP-003"));
    assert.ok(ids.includes("SG-MCP-004"));
    assert.ok(ids.includes("SG-MCP-005"));
    assert.ok(ids.includes("SG-MCP-006"));
  });

  it("passes clean pinned MCP config using env interpolation, HTTPS, and narrow workspace path", () => {
    const ids = scanMcp(".mcp.json", {
      mcpServers: {
        safeFs: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "/workspace/project"],
          env: {
            GITHUB_TOKEN: "${GITHUB_TOKEN}",
          },
        },
        localHttp: {
          url: "http://127.0.0.1:3400/mcp",
        },
        remoteTls: {
          url: "https://mcp.example.com/rpc",
        },
      },
    });

    assert.deepEqual(ids, []);
  });
});
