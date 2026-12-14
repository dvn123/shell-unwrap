// The Claude hook's decisions, run the way Claude Code runs it: each row of
// test/decisions.tsv pipes one Bash tool call into the built binary,
// installed in a temporary Claude root with test/policy.json, and reads the
// decision. internal/unwrap/decisions_test.go judges the same table in
// process.

import { beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const DIST = join(import.meta.dir, "../dist/hook");

interface Row {
  readonly line: number;
  readonly group: string;
  readonly command: string;
  readonly decision: string;
  readonly fragment: string;
}

/** The decision table's rows, with escapes filled in and placeholders kept. */
function table(): Row[] {
  const lines = readFileSync(join(import.meta.dir, "decisions.tsv"), "utf8").split("\n");
  return lines.flatMap((text, index) => {
    if (!text || text.startsWith("#") || text.startsWith("group\t")) return [];
    const [group = "", command = "", decision = "", fragment = ""] = text.split("\t");
    return [
      { line: index + 1, group, command: command.replaceAll("\\n", "\n").replaceAll("\\t", "\t"), decision, fragment },
    ];
  });
}

let root: string;

beforeAll(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "shell-unwrap-")));
  mkdirSync(join(root, "extra"));
  // The symlinks the table's redirect rows write through, and `escape/back`,
  // which leads from outside back to extra for the cd rows.
  const outside = mkdtempSync(join(tmpdir(), "shell-unwrap-outside-"));
  symlinkSync(outside, join(root, "escape"));
  symlinkSync(join(root, "extra"), join(outside, "back"));
  symlinkSync(join(root, "extra"), join(root, "inner"));
  symlinkSync(join(root, ".env"), join(root, "env-link"));
  // Directories git would take for a bare repository: `bare`; `linked`,
  // whose commondir names bare; and `dotgit`, whose empty `.git` directory
  // git passes over. `bare/work` is a repository of its own.
  for (const dir of [
    "bare/objects",
    "bare/refs",
    "linked",
    "dotgit/.git",
    "dotgit/objects",
    "dotgit/refs",
    "bare/work/.git/objects",
    "bare/work/.git/refs",
  ]) {
    mkdirSync(join(root, dir), { recursive: true });
  }
  for (const head of ["bare", "linked", "dotgit", "bare/work/.git"]) {
    writeFileSync(join(root, head, "HEAD"), "ref: refs/heads/main\n");
  }
  writeFileSync(join(root, "linked/commondir"), "../bare\n");
  cpSync(DIST, join(root, "hooks"), { recursive: true });
  const policy = readFileSync(join(import.meta.dir, "policy.json"), "utf8").replaceAll("{extra}", join(root, "extra"));
  const { permissions, commands, policy: judgement } = JSON.parse(policy);
  writeFileSync(join(root, "settings.json"), JSON.stringify({ permissions }));
  writeFileSync(join(root, "shell-unwrap.json"), JSON.stringify({ commands, policy: judgement }));
});

async function hook(tool: string, command: string, mode = "default") {
  const event = { tool_name: tool, tool_input: { command }, cwd: root, permission_mode: mode };
  const run = Bun.spawn([join(root, "hooks/shell-unwrap"), "claude"], {
    stdin: new Blob([JSON.stringify(event)]),
    stdout: "pipe",
    stderr: "pipe",
    // Where `mktemp` with no template puts its file, as in decisions_test.go.
    env: { ...process.env, TMPDIR: join(root, "extra"), HC_TERMINAL_ID: "t9", HERDR_PANE_ID: "w1:p2" },
  });
  const output = await new Response(run.stdout).text();
  expect(await run.exited).toBe(0);
  return output ? JSON.parse(output).hookSpecificOutput : undefined;
}

describe("claude hook", () => {
  test.each(table())("decisions.tsv:$line $group $command", async (row) => {
    const command = row.command.replaceAll("{extra}", join(root, "extra")).replaceAll("{root}", root);
    const output = await hook("Bash", command);
    expect(output?.permissionDecision ?? "abstain").toBe(row.decision);
    // An abstain prints nothing; the in-process test checks its reason.
    if (row.decision === "deny" || row.decision === "ask") {
      expect(output.permissionDecisionReason).toContain(row.fragment);
    }
  });

  test("bypass mode drops asks and the -- advice, and keeps denies", async () => {
    expect(await hook("Bash", "git push origin main", "bypassPermissions")).toBeUndefined();
    expect(await hook("Bash", "rg -n x $f", "bypassPermissions")).toBeUndefined();
    expect((await hook("Bash", "timeout 5 rm build", "bypassPermissions"))?.permissionDecision).toBe("deny");
  });

  test("a Monitor command gets the Bash decision", async () => {
    // Monitor runs its command in the Bash tool's shell, typically as a
    // polling loop, so every guard applies as written.
    for (const command of [
      "while true; do git status; rg -n x; done",
      "while true; do git status; timeout 5 rm build; done",
      "for r in o; do git push $r; done",
      "rg -n x $f",
      "while true; do git status; curl x; done",
    ]) {
      expect(await hook("Monitor", command)).toEqual(await hook("Bash", command));
    }
    expect((await hook("Monitor", "while true; do git status; timeout 5 rm build; done"))?.permissionDecision).toBe(
      "deny",
    );
  });

  test("other tools and a WebSocket Monitor get no decision", async () => {
    expect(await hook("Read", "git status")).toBeUndefined();
    const run = Bun.spawn([join(root, "hooks/shell-unwrap"), "claude"], {
      stdin: new Blob([
        JSON.stringify({ tool_name: "Monitor", tool_input: { ws: { url: "wss://x" }, description: "d" }, cwd: root }),
      ]),
      stdout: "pipe",
    });
    expect(await new Response(run.stdout).text()).toBe("");
    expect(await run.exited).toBe(0);
  });

  // A root of its own whose policy adds `setting`.
  const withPolicy = (setting: Record<string, string>) => {
    const own = realpathSync(mkdtempSync(join(tmpdir(), "shell-unwrap-")));
    cpSync(DIST, join(own, "hooks"), { recursive: true });
    cpSync(join(root, "settings.json"), join(own, "settings.json"));
    const extras = JSON.parse(readFileSync(join(root, "shell-unwrap.json"), "utf8"));
    writeFileSync(
      join(own, "shell-unwrap.json"),
      JSON.stringify({ ...extras, policy: { ...extras.policy, ...setting } }),
    );
    return own;
  };
  const decide = async (own: string, command: string, mode = "default") => {
    const event = { tool_name: "Bash", tool_input: { command }, cwd: own, permission_mode: mode };
    const run = Bun.spawn([join(own, "hooks/shell-unwrap"), "claude"], {
      stdin: new Blob([JSON.stringify(event)]),
      stdout: "pipe",
    });
    const output = await new Response(run.stdout).text();
    expect(await run.exited).toBe(0);
    return output ? JSON.parse(output).hookSpecificOutput : undefined;
  };

  test("the prompts policy denies, with the reason, every command that would prompt", async () => {
    const unprompted = withPolicy({ prompts: "deny" });
    for (const [command, reason] of [
      ["curl x", "no allow rule covers"],
      ["git push origin main", "needs approval"],
      ["$tool status", "dynamic program"],
    ] as const) {
      const output = await decide(unprompted, command);
      expect(output?.permissionDecision).toBe("deny");
      expect(output?.permissionDecisionReason).toContain(reason);
      expect(output?.permissionDecisionReason).toContain("prompts are off");
    }
    // Allows and denies are unchanged, and bypass mode drops the stand-in.
    expect((await decide(unprompted, "git status"))?.permissionDecision).toBe("allow");
    expect((await decide(unprompted, "timeout 5 rm build"))?.permissionDecisionReason).not.toContain("prompts are off");
    expect(await decide(unprompted, "curl x", "bypassPermissions")).toBeUndefined();
  });

  test("the restructure policy turns a give-up on how a command is written into the rewrite", async () => {
    const deny = withPolicy({ restructure: "deny" });
    for (const [command, rewrite] of [
      ["$tool status", "name the program literally"],
      ["cd $d && git status", "cd to a literal path"],
      ["git -C $d status", "git -C ~/repo"],
      ["jq $option .", "spell the values out"],
      ["for f in $(ls); do jq $f .; done", "spell the values out"],
    ] as const) {
      const output = await decide(deny, command);
      expect(output?.permissionDecision).toBe("deny");
      expect(output?.permissionDecisionReason).toContain(rewrite);
    }
    // No rewrite makes an unmatched program allowed, so it stays a prompt,
    // as does a command with one such step beside a rewritable one. A program
    // named at run time stops the reading of the whole script, so it is
    // rewritten first whatever else the script runs.
    expect(await decide(deny, "curl x")).toBeUndefined();
    expect(await decide(deny, "jq $option .; curl x")).toBeUndefined();
    expect((await decide(deny, "$tool status; curl x"))?.permissionDecision).toBe("deny");
    // So does one a deny rule may match: a rewrite could make it a deny.
    expect(await decide(deny, "git $sub")).toBeUndefined();
    // A guard still decides first.
    expect((await decide(deny, "$tool status; timeout 5 rm build"))?.permissionDecisionReason).not.toContain(
      "literally",
    );
    // Bypass mode drops it, as it does an ask.
    expect(await decide(deny, "$tool status", "bypassPermissions")).toBeUndefined();
    expect((await decide(withPolicy({ restructure: "ask" }), "$tool status"))?.permissionDecision).toBe("ask");
    // Nothing but deny or ask is read, so the setting can never allow.
    expect(await decide(withPolicy({ restructure: "allow" }), "$tool status")).toBeUndefined();
    // Without the setting the hook leaves it to Claude, as before.
    expect(await hook("Bash", "$tool status")).toBeUndefined();
  });

  test("a missing settings file asks, so the guards fail closed", async () => {
    const bare = mkdtempSync(join(tmpdir(), "shell-unwrap-"));
    cpSync(DIST, join(bare, "hooks"), { recursive: true });
    const run = Bun.spawn([join(bare, "hooks/shell-unwrap"), "claude"], {
      stdin: new Blob([JSON.stringify({ tool_name: "Bash", tool_input: { command: "rm x" } })]),
      stdout: "pipe",
    });
    const output = JSON.parse(await new Response(run.stdout).text()).hookSpecificOutput;
    expect(output.permissionDecision).toBe("ask");
    expect(await run.exited).toBe(0);
  });

  test("the binary decides a batch as each host does", async () => {
    // The advice to put `--` before run-time paths is Claude's alone, and
    // never hides a deny later in the script.
    const items = [
      "git status",
      "timeout 5 rm x",
      "for r in o; do git push $r; done",
      "rg -n x $f",
      "rg -n x $f; rm -rf y",
    ].map((script) => ({ script, cwd: root }));
    const decide = async (host: string) => {
      const run = Bun.spawn([join(DIST, "shell-unwrap"), "decide", host, join(root, "settings.json")], {
        stdin: new Blob([JSON.stringify(items)]),
        stdout: "pipe",
      });
      return JSON.parse(await new Response(run.stdout).text());
    };
    expect(await decide("claude")).toEqual(["allow", "deny", "ask", "deny", "deny"]);
    expect(await decide("codex")).toEqual([null, "deny", null, null, "deny"]);
  });

  test("the binary prints the peel without reading stdin", async () => {
    const run = Bun.spawn([join(DIST, "shell-unwrap"), "spellings", "timeout 5 rm x"], {
      stdin: "ignore",
      stdout: "pipe",
    });
    expect(JSON.parse(await new Response(run.stdout).text())).toEqual({ "timeout 5 rm x": ["rm x"] });
  });
});
