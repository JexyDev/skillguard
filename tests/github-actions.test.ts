import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { GITHUB_ACTIONS_RULES } from "../src/rules/github-actions.js";
import type { FileContext } from "../src/types.js";

function scanWorkflow(relativePath: string, content: string): string[] {
  const fileName = relativePath.split("/").pop() ?? relativePath;
  const dot = fileName.lastIndexOf(".");
  const ctx: FileContext = {
    absolutePath: `/tmp/${relativePath}`,
    relativePath,
    fileName,
    extension: dot >= 0 ? fileName.slice(dot).toLowerCase() : "",
    content,
    lines: content.split(/\r?\n/),
  };
  return GITHUB_ACTIONS_RULES.flatMap((r) => r.check(ctx)).map((f) => f.ruleId);
}

describe("GitHub Actions CI/CD supply-chain rules", () => {
  it("flags unpinned action, pull_request_target PR head checkout, script injection, and write-all", () => {
    const workflow = [
      "name: Unsafe PR Workflow",
      "on:",
      "  pull_request_target:",
      "permissions: write-all",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: ${{ github.event.pull_request.head.sha }}",
      "      - name: Echo PR title",
      "        run: |",
      "          echo \"${{ github.event.pull_request.title }}\"",
    ].join("\n");

    const ids = scanWorkflow(".github/workflows/pr.yml", workflow);
    assert.ok(ids.includes("SG-GHA-001"));
    assert.ok(ids.includes("SG-GHA-002"));
    assert.ok(ids.includes("SG-GHA-003"));
    assert.ok(ids.includes("SG-GHA-004"));
    assert.equal(ids.includes("SG-GHA-005"), false);
  });

  it("flags missing explicit permissions block on workflow files", () => {
    const workflow = [
      "name: Minimal CI",
      "on: [push]",
      "jobs:",
      "  test:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: ./local-action",
    ].join("\n");

    const ids = scanWorkflow(".github/workflows/minimal.yaml", workflow);
    assert.equal(ids.includes("SG-GHA-001"), false);
    assert.ok(ids.includes("SG-GHA-005"));
  });

  it("passes SHA-pinned workflow using least-privilege permissions and env-bound inputs", () => {
    const safeWorkflow = [
      "name: Safe CI",
      "on:",
      "  pull_request:",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  test:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
      "      - name: Echo safely",
      "        env:",
      "          PR_TITLE: ${{ github.event.pull_request.title }}",
      "        run: echo \"$PR_TITLE\"",
    ].join("\n");

    assert.deepEqual(scanWorkflow(".github/workflows/safe.yml", safeWorkflow), []);
  });

  it("scans action.yml for unpinned uses and script injection without requiring workflow permissions block", () => {
    const action = [
      "name: Demo Action",
      "runs:",
      "  using: composite",
      "  steps:",
      "    - uses: actions/setup-node@v4",
      "    - shell: bash",
      "      run: echo ${{ github.head_ref }}",
    ].join("\n");

    const ids = scanWorkflow("action.yml", action);
    assert.ok(ids.includes("SG-GHA-001"));
    assert.ok(ids.includes("SG-GHA-003"));
    assert.equal(ids.includes("SG-GHA-005"), false);
  });

  it("detects workflow files even when scanning .github directory directly", () => {
    const ctx: FileContext = {
      absolutePath: "/repo/.github/workflows/ci.yml",
      relativePath: "workflows/ci.yml",
      fileName: "ci.yml",
      extension: ".yml",
      content: "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
      lines: ["name: CI", "on: [push]", "jobs:", "  t:", "    runs-on: ubuntu-latest", "    steps:", "      - uses: actions/checkout@v4"],
    };
    const ids = GITHUB_ACTIONS_RULES.flatMap((r) => r.check(ctx)).map((f) => f.ruleId);
    assert.ok(ids.includes("SG-GHA-001"));
    assert.ok(ids.includes("SG-GHA-005"));
  });
});
