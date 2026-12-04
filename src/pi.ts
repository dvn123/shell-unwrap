/**
 * Pi extension: shell-unwrap is Pi's whole shell policy. On every `bash` tool
 * call it asks the binary beside it and lets the command run, blocks it with
 * the reason, or asks the user. An approval may cover the same command for
 * the rest of the session. Without a UI an ask blocks, so the rules fail
 * closed, as they do when the binary cannot run.
 */

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { BINARY_NAME, judge } from "./judge.ts";

const BINARY = join(dirname(fileURLToPath(import.meta.url)), BINARY_NAME);
const ONCE = "Yes";
const SESSION = "Yes, for this session";

interface ToolCall {
  readonly toolName: string;
  readonly input: { readonly command?: unknown };
}

interface Context {
  readonly hasUI: boolean;
  readonly cwd: string;
  readonly ui: { select(title: string, options: string[]): Promise<string | undefined> };
}

type Block = { block: true; reason: string } | undefined;

interface Pi {
  on(event: "tool_call", handler: (event: ToolCall, ctx: Context) => Promise<Block>): void;
}

/** The handler for one session: its approvals last as long as it does. */
export function gate(binary = BINARY): (event: ToolCall, ctx: Context) => Promise<Block> {
  const approved = new Set<string>();
  return async (event, ctx) => {
    const command = event.input.command;
    if (event.toolName !== "bash" || typeof command !== "string") return undefined;
    const verdict = await judge(binary, [command], ctx.cwd);
    const reason = verdict.reason ?? "shell-unwrap: the command needs approval";
    if (verdict.decision === "allow" || (verdict.decision === "ask" && approved.has(command))) return undefined;
    if (verdict.decision === "deny") return { block: true, reason };
    if (!ctx.hasUI) return { block: true, reason: `${reason}; there is no UI to ask in` };
    const choice = await ctx.ui.select(`${reason}\n\n  ${command}\n\nRun it?`, [ONCE, SESSION, "No"]);
    if (choice === SESSION) approved.add(command);
    return choice === ONCE || choice === SESSION ? undefined : { block: true, reason: "Blocked by the user" };
  };
}

export default function shellUnwrap(pi: Pi): void {
  pi.on("tool_call", gate());
}
