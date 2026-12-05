// The hosts whose whole shell policy is shell-unwrap: the OpenCode plugin and
// the Pi extension, each run against the built binary installed beside its
// rules, as coding-agent-sync installs it.

import { beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
    expect(await judged(["git status"], "deny")).toEqual({ action: "shell", resources: ["git status"], effect: "deny" });
    expect((await judged(["rm x"], "allow", "read")).effect).toBe("allow");
  });

  test("the prompts policy denies what would ask", async () => {
    expect((await judged(["unknown"], "ask", "shell", unprompted)).effect).toBe("deny");
    expect((await judged(["git status"], "ask", "shell", unprompted)).effect).toBe("allow");
  });

  test("denies when the binary cannot run", async () => {
    const event = await judged(["git status"], "ask", "shell", join(DIST, "missing"));
    expect(event).toMatchObject({ effect: "deny", message: expect.stringContaining("could not run") });
  });
});

describe("pi extension", () => {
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
    expect(await handler({ toolName: "read", input: { command: "rm x" } }, context)).toBeUndefined();
  });
});
