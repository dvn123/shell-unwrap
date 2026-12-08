// The hosts whose whole shell policy is shell-unwrap: the OpenCode plugin and
// the Pi extension, each run against the built binary installed beside its
// rules, as coding-agent-sync installs it.

import { beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { judge } from "../src/judge.ts";
import { type Evaluation, review } from "../src/opencode.ts";
import { gate } from "../src/pi.ts";

const DIST = join(import.meta.dir, "../dist/hook");
const { policy: POLICY } = await Bun.file(join(import.meta.dir, "policy.json")).json();
const COMMANDS = {
  allow: [
    { command: "git", subcommand: ["status"] },
    { command: "bq" },
    { command: "make", subcommand: ["check"], exact: true },
  ],
  ask: [{ command: "bq", subcommand: ["cp"] }],
  deny: [{ command: "rm", reason: "use trash" }],
};

function install(policy: object): string {
  const root = mkdtempSync(join(tmpdir(), "shell-unwrap-judge-"));
  cpSync(DIST, root, { recursive: true });
  writeFileSync(join(root, "shell-unwrap.json"), JSON.stringify({ commands: COMMANDS, policy }));
  return join(root, "shell-unwrap");
}

let binary: string;
let unprompted: string;

beforeAll(() => {
  binary = install(POLICY);
  unprompted = install({ ...POLICY, prompts: "deny" });
});

describe("judge on files and web tools", () => {
  // The Claude permission set coding-agent-sync writes for a host with no
  // Claude settings.
  const permissions = {
    allow: ["Read(**)", "Edit(**)", "WebFetch(*)"],
    ask: ["WebSearch(*)", "Edit(**/*.lock)"],
    deny: ["Read(//**/.env)", "Edit(//**/.env)", "WebFetch(*)"],
  };
  let filed: string;
  let cwd: string;

  beforeAll(() => {
    cwd = realpathSync(mkdtempSync(join(tmpdir(), "shell-unwrap-files-")));
    filed = join(cwd, "shell-unwrap");
    cpSync(join(DIST, "shell-unwrap"), filed);
    writeFileSync(join(cwd, "shell-unwrap.json"), JSON.stringify({ commands: COMMANDS, permissions }));
  });

  test.each([
    [{ files: [{ path: "src/a.txt", write: false }] }, "allow"],
    [{ files: [{ path: "src/a.txt", write: true }] }, "allow"],
    [{ files: [{ path: "bun.lock", write: true }] }, "ask"],
    [{ files: [{ path: "nested/.env", write: false }] }, "deny"],
    // Outside the working directory no rule allows the write.
    [{ files: [{ path: "/etc/hosts", write: true }] }, "ask"],
    [{ files: [{ path: "/etc/hosts", write: false }] }, "ask"],
    // The strictest file decides.
    [
      {
        files: [
          { path: "a.txt", write: false },
          { path: ".env", write: false },
        ],
      },
      "deny",
    ],
    // The strictest effect that names a web tool decides it.
    [{ tool: "webfetch" }, "deny"],
    [{ tool: "websearch" }, "ask"],
    [{ commands: ["git status"], files: [{ path: ".env", write: true }] }, "deny"],
  ] as const)("judges %j as %s", async (request, expected) => {
    expect((await judge(filed, { ...request, cwd })).decision).toBe(expected);
  });
});

describe("opencode plugin", () => {
  async function judged(resources: string[], effect: Evaluation["effect"] = "ask", action = "shell", from = binary) {
    const event: Evaluation = { action, resources, effect };
    await review(event, from);
    return event;
  }

  // An allow rests on a rule that covers every word zsh runs, reached only
  // through the policy's transparent wrappers; a guard reads every spelling.
  test.each([
    ["git status", "allow"],
    ["timeout 30 git status -s", "allow"],
    ["GIT_EDITOR=true git status", "allow"],
    ["xargs -n1 git status", "allow"],
    ["bq ls", "allow"],
    ["bq cp a b", "ask"],
    ["xargs -n1 bq cp a b", "ask"],
    ['bq "cp" a b', "ask"],
    ["unknown", "ask"],
    ["FOO=1 git status", "ask"],
    ["/tmp/timeout 30 git status", "ask"],
    ["git status $(ls)", "ask"],
    ["xargs make check", "ask"],
    ["rm -rf x", "deny"],
    ["timeout 30 rm -rf x", "deny"],
    ["samply record rm -rf x", "deny"],
    ["hyperfine --setup 'rm -rf x' 'git status'", "deny"],
  ] as const)("judges %s as %s", async (command, expected) => {
    expect((await judged([command])).effect).toBe(expected);
  });

  test("a deny carries its rule's reason", async () => {
    expect((await judged(["timeout 30 rm -rf x"])).message).toBe("`rm -rf x` is denied by the shell rules: use trash");
  });

  test("the strictest command decides a call", async () => {
    expect((await judged(["git status", "unknown"])).effect).toBe("ask");
    expect((await judged(["unknown", "git status", "rm x"])).effect).toBe("deny");
  });

  test("OpenCode's own deny and other actions stand", async () => {
    expect(await judged(["git status"], "deny")).toEqual({
      action: "shell",
      resources: ["git status"],
      effect: "deny",
    });
    expect((await judged(["rm x"], "ask", "webfetch")).effect).toBe("ask");
    expect((await judged(["rm x"], "allow", "github_get_me")).effect).toBe("allow");
  });

  test("the prompts policy denies what would ask", async () => {
    expect((await judged(["unknown"], "ask", "shell", unprompted)).effect).toBe("deny");
    expect((await judged(["git status"], "ask", "shell", unprompted)).effect).toBe("allow");
  });

  test("judges the full script from execute.before when it uniquely matches scanned resources", async () => {
    // OpenCode's scanner drops the leading variable assignment; judging only the
    // scanned resource asks (`bq cp` may match), while full-script judging unrolls it.
    const script = 'SUB=ls; bq "$SUB"';
    const scannedOnly: Evaluation = { action: "shell", resources: ['bq "$SUB"'], effect: "ask" };
    await review(scannedOnly, binary, tmpdir());
    expect(scannedOnly.effect).toBe("ask");

    const withRaw: Evaluation = { action: "shell", resources: ['bq "$SUB"'], effect: "ask" };
    await review(withRaw, binary, tmpdir(), [{ command: script }]);
    expect(withRaw.effect).toBe("allow");

    // Ambiguous concurrent calls fall back safely to the scanned resources.
    const ambiguous: Evaluation = { action: "shell", resources: ['bq "$SUB"'], effect: "ask" };
    await review(ambiguous, binary, tmpdir(), [{ command: script }, { command: 'SUB=cp; bq "$SUB"' }]);
    expect(ambiguous.effect).toBe("ask");
  });

  test("denies when the binary cannot run", async () => {
    const event = await judged(["git status"], "ask", "shell", join(DIST, "missing"));
    expect(event).toMatchObject({ effect: "deny", message: expect.stringContaining("could not run") });
    const read = await judged(["a.txt"], "ask", "read", join(DIST, "missing"));
    expect(read).toMatchObject({ effect: "deny", message: expect.stringContaining("could not run") });
  });

  describe("file actions", () => {
    // A session directory with the Claude permission set coding-agent-sync
    // writes beside the binary; `extra` is an allowed directory outside it.
    let filed: string;
    let session: string;
    let extra: string;

    beforeAll(() => {
      const root = realpathSync(mkdtempSync(join(tmpdir(), "shell-unwrap-opencode-")));
      session = join(root, "session");
      extra = join(root, "extra");
      for (const directory of [session, extra]) mkdirSync(directory);
      const permissions = {
        allow: ["Read(**)", "Edit(**)", `Edit(/${extra}/**)`],
        ask: ["Edit(**/*.lock)"],
        deny: ["Read(//**/.env)", "Edit(//**/.env)"],
        additionalDirectories: [extra],
      };
      filed = join(root, "shell-unwrap");
      cpSync(join(DIST, "shell-unwrap"), filed);
      writeFileSync(join(root, "shell-unwrap.json"), JSON.stringify({ commands: COMMANDS, permissions }));
    });

    async function filedEffect(action: string, resource: string, effect: Evaluation["effect"] = "ask") {
      const event: Evaluation = { action, resources: [resource.replaceAll("{extra}", extra)], effect };
      await review(event, filed, session);
      return event;
    }

    // OpenCode names a file inside the session directory relative to it, and
    // an external directory as `<directory>/*`.
    test.each([
      ["read", "src/a.txt", "allow"],
      ["read", "./src/a.txt", "allow"],
      ["edit", "src/a.txt", "allow"],
      ["read", "nested/.env", "deny"],
      ["edit", ".env", "deny"],
      ["read", "{extra}/.env", "deny"],
      ["edit", "{extra}/a.txt", "allow"],
      ["external_directory", "{extra}/*", "allow"],
      // What the path rules ask for or do not decide stays with OpenCode.
      ["edit", "bun.lock", "ask"],
      ["edit", "/etc/hosts", "ask"],
      ["external_directory", "/etc/*", "ask"],
      // A path on another machine and an unanalyzed command's `*` are not judged.
      ["read", "gpu:/work/.env", "ask"],
      ["external_directory", "*", "ask"],
    ] as const)("%s of %s is %s", async (action, resource, expected) => {
      expect((await filedEffect(action, resource)).effect).toBe(expected);
    });

    test("an allow OpenCode already gave stands where the path rules only ask", async () => {
      expect((await filedEffect("edit", "/etc/hosts", "allow")).effect).toBe("allow");
      expect((await filedEffect("edit", "bun.lock", "allow")).effect).toBe("allow");
    });

    test("a deny overrides an allow OpenCode gave, with the rule", async () => {
      expect(await filedEffect("read", ".env", "allow")).toMatchObject({
        effect: "deny",
        message: expect.stringContaining("Read(//**/.env)"),
      });
    });
  });
});

describe("pi extension", () => {
  const SESSION_ANSWER = "Yes, for this session";

  function session(answers: (string | undefined)[], hasUI = true, from = binary) {
    const asked: string[] = [];
    const handler = gate(from);
    const ui = {
      select: async (title: string) => {
        asked.push(title);
        return answers.shift();
      },
    };
    const run = (command: string) => handler({ toolName: "bash", input: { command } }, { hasUI, cwd: tmpdir(), ui });
    return { run, asked };
  }

  test("runs an allowed command and blocks a denied one with its reason, unasked", async () => {
    const { run, asked } = session([]);
    expect(await run("timeout 30 git status")).toBeUndefined();
    expect(await run("timeout 30 rm -rf x")).toEqual({
      block: true,
      reason: "`rm -rf x` is denied by the shell rules: use trash",
    });
    expect(asked).toEqual([]);
  });

  test("asks for any other command and follows the answer", async () => {
    const { run, asked } = session(["Yes", "No", undefined]);
    expect(await run("bq cp a b")).toBeUndefined();
    expect(await run("bq cp a b")).toEqual({ block: true, reason: "Blocked by the user" });
    expect(await run("unknown")).toEqual({ block: true, reason: "Blocked by the user" });
    expect(asked).toHaveLength(3);
    expect(asked[0]).toContain("`bq cp a b` needs approval");
  });

  test("an approval for the session covers the same command only", async () => {
    const { run, asked } = session(["Yes, for this session", "No"]);
    expect(await run("bq cp a b")).toBeUndefined();
    expect(await run("bq cp a b")).toBeUndefined();
    expect(await run("bq cp a c")).toEqual({ block: true, reason: "Blocked by the user" });
    expect(asked).toHaveLength(2);
  });

  test("blocks an ask without a UI, and everything when the binary cannot run", async () => {
    expect((await session([], false).run("unknown"))?.reason).toContain("no UI to ask in");
    expect((await session([], true, join(DIST, "missing")).run("git status"))?.reason).toContain("could not run");
  });

  test("leaves other tools alone", async () => {
    const handler = gate(binary);
    const context = { hasUI: false, cwd: tmpdir(), ui: { select: async () => undefined } };
    expect(await handler({ toolName: "mcp__docs__search", input: { path: ".env" } }, context)).toBeUndefined();
  });

  describe("file tools", () => {
    let project: string;
    let filed: string;

    beforeAll(() => {
      project = realpathSync(mkdtempSync(join(tmpdir(), "shell-unwrap-pi-files-")));
      const root = mkdtempSync(join(tmpdir(), "shell-unwrap-pi-"));
      cpSync(DIST, root, { recursive: true });
      const permissions = { allow: ["Read(**)", "Edit(**)"], deny: ["Read(//**/.env)", "Edit(//**/.env)"] };
      writeFileSync(join(root, "shell-unwrap.json"), JSON.stringify({ commands: COMMANDS, permissions }));
      filed = join(root, "shell-unwrap");
    });

    function files(answers: (string | undefined)[], hasUI = true) {
      const asked: string[] = [];
      const handler = gate(filed);
      const ui = {
        select: async (title: string) => {
          asked.push(title);
          return answers.shift();
        },
      };
      const run = (toolName: string, input: object) => handler({ toolName, input }, { hasUI, cwd: project, ui });
      return { run, asked };
    }

    // A read rule gates every tool that reads, and an edit rule both tools
    // that write. A search with no path reads the working directory.
    test.each([
      ["read", { path: "src/a.ts" }, true],
      ["read", { path: "@src/a.ts" }, true],
      ["read", { file_path: "src/a.ts" }, true],
      ["grep", { pattern: "x" }, true],
      ["find", { pattern: "*.ts", path: "src" }, true],
      ["ls", {}, true],
      ["edit", { path: "src/a.ts" }, true],
      ["write", { path: "src/new.ts" }, true],
      ["read", { path: "config/.env" }, false],
      ["grep", { pattern: "KEY", path: ".env" }, false],
      ["write", { path: "@.env" }, false],
    ] as const)("%s %j runs unasked: %p", async (tool, input, runs) => {
      const { run, asked } = files([]);
      const blocked = await run(tool, input);
      expect(blocked === undefined).toBe(runs);
      if (!runs) expect(blocked?.reason).toContain("is denied by");
      expect(asked).toEqual([]);
    });

    test("asks for a file outside the working directory, once per session when approved for it", async () => {
      const { run, asked } = files([SESSION_ANSWER, "No"]);
      expect(await run("read", { path: "/etc/hosts" })).toBeUndefined();
      expect(await run("read", { path: "/etc/hosts" })).toBeUndefined();
      expect(await run("write", { path: "/etc/hosts" })).toEqual({ block: true, reason: "Blocked by the user" });
      expect(asked).toHaveLength(2);
      expect(asked[0]).toContain("read /etc/hosts");
    });

    test("blocks an ask without a UI", async () => {
      expect((await files([], false).run("write", { path: "/etc/hosts" }))?.reason).toContain("no UI to ask in");
    });
  });
});
