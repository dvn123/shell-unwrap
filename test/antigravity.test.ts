// The Antigravity hook's decisions, run the way Antigravity runs it: each
// case pipes one `PreToolUse` event into the built binary, installed beside
// its rules, and reads the decision in Antigravity's spelling.

import { beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const DIST = join(import.meta.dir, "../dist/hook");

let hooks: string;
let workspace: string;
let granted: string;

beforeAll(() => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "shell-unwrap-antigravity-")));
  hooks = join(root, "hooks");
  workspace = join(root, "workspace");
  granted = join(root, "granted");
  for (const directory of [hooks, workspace, granted]) mkdirSync(directory);
  cpSync(join(DIST, "shell-unwrap"), join(hooks, "shell-unwrap"));
  // The Claude permission set coding-agent-sync writes beside the hook.
  const rules = {
    commands: { allow: [{ command: "git", subcommand: ["status"] }], deny: [{ command: "rm", reason: "use trash" }] },
    permissions: {
      allow: ["Read(**)", "Edit(**)", `Edit(/${granted}/**)`],
      ask: ["Edit(**/*.lock)"],
      deny: ["Read(//**/.env)", "Edit(//**/.env)"],
      additionalDirectories: [granted],
    },
  };
  writeFileSync(join(hooks, "shell-unwrap.json"), JSON.stringify(rules));
});

async function hook(event: unknown, from = hooks) {
  const run = Bun.spawn([join(from, "shell-unwrap"), "antigravity"], {
    stdin: new Blob([JSON.stringify(event)]),
    stdout: "pipe",
    stderr: "pipe",
  });
  const output = await new Response(run.stdout).text();
  return { code: await run.exited, verdict: output ? JSON.parse(output) : undefined };
}

const call = (name: string, args: Record<string, unknown>) => ({ toolCall: { name, args }, cwd: workspace });

describe("antigravity hook", () => {
  test.each([
    // Each file tool, by the argument that names its path: the CLI's, then
    // the App's.
    ["read_file", { Path: "src/a.txt" }, "auto_approve"],
    ["write_file", { Path: "src/a.txt", Content: "x" }, "auto_approve"],
    ["edit_file", { Path: "src/a.txt", Target: "a", Replacement: "b" }, "auto_approve"],
    ["read_file", { Path: "nested/.env" }, "deny"],
    ["edit_file", { Path: "bun.lock" }, "force_ask"],
    ["view_file", { AbsolutePath: "src/a.txt" }, "auto_approve"],
    ["list_dir", { DirectoryPath: "." }, "auto_approve"],
    ["find_by_name", { SearchDirectory: "src", Pattern: "*.go" }, "auto_approve"],
    ["grep_search", { SearchPath: "src", Query: "x" }, "auto_approve"],
    ["write_to_file", { TargetFile: "src/a.txt", CodeContent: "x" }, "auto_approve"],
    ["replace_file_content", { TargetFile: "src/a.txt" }, "auto_approve"],
    ["multi_replace_file_content", { TargetFile: "src/a.txt" }, "auto_approve"],
    // A glob secret path, which Antigravity's own file rules cannot hold.
    ["view_file", { AbsolutePath: "nested/.env" }, "deny"],
    ["grep_search", { SearchPath: "nested/.env", Query: "KEY" }, "deny"],
    ["write_to_file", { TargetFile: "nested/.env" }, "deny"],
    // An ask rule prompts past a grant; a path no rule decides asks.
    ["replace_file_content", { TargetFile: "bun.lock" }, "force_ask"],
    ["write_to_file", { TargetFile: "/etc/hosts" }, "ask"],
    ["view_file", { AbsolutePath: "/etc/hosts" }, "ask"],
  ] as const)("%s %j gets %s", async (name, args, expected) => {
    expect((await hook(call(name, args))).verdict.decision).toBe(expected);
  });

  test("an allowed directory outside the workspace is approved", async () => {
    expect((await hook(call("write_to_file", { TargetFile: join(granted, "a.txt") }))).verdict.decision).toBe(
      "auto_approve",
    );
  });

  test("a deny names the rule", async () => {
    const { verdict } = await hook(call("view_file", { AbsolutePath: ".env" }));
    expect(verdict.reason).toContain("is denied by `Read(//**/.env)`");
  });

  test("a command is decided by the command rules", async () => {
    expect((await hook(call("run_command", { CommandLine: "git status" }))).verdict.decision).toBe("auto_approve");
    expect((await hook(call("run_command", { CommandLine: "rm x" }))).verdict.decision).toBe("deny");
    expect((await hook(call("run_command", { CommandLine: "unknown" }))).verdict.decision).toBe("ask");
  });

  test.each([
    // Antigravity's own rules have no action for web search.
    ["deny", "deny"],
    ["ask", "force_ask"],
    ["allow", "allow"],
  ] as const)("a web search under a %s rule gets %s", async (effect, expected) => {
    const root = mkdtempSync(join(tmpdir(), "shell-unwrap-antigravity-web-"));
    cpSync(join(DIST, "shell-unwrap"), join(root, "shell-unwrap"));
    writeFileSync(join(root, "shell-unwrap.json"), JSON.stringify({ permissions: { [effect]: ["WebSearch(*)"] } }));
    expect((await hook(call("search_web", { query: "x" }), root)).verdict.decision).toBe(expected);
  });

  test("any other tool, and a file tool that names no path, is left to Antigravity", async () => {
    expect((await hook(call("search_web", { query: ".env" }))).verdict).toEqual({ decision: "allow" });
    expect((await hook(call("invoke_subagent", { Prompt: "x" }))).verdict).toEqual({ decision: "allow" });
    expect((await hook(call("grep_search", { Query: "x" }))).verdict).toEqual({ decision: "allow" });
  });

  test("fails, which blocks the call, when the rules cannot be read", async () => {
    const bare = mkdtempSync(join(tmpdir(), "shell-unwrap-antigravity-bare-"));
    cpSync(join(DIST, "shell-unwrap"), join(bare, "shell-unwrap"));
    const { code, verdict } = await hook(call("view_file", { AbsolutePath: "a.txt" }), bare);
    expect(code).not.toBe(0);
    expect(verdict).toBeUndefined();
  });
});
