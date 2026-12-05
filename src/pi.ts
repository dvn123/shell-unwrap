/**
 * Pi extension: shell-unwrap is Pi's whole policy for shell commands and for
 * the built-in file tools. On every such tool call it asks the binary beside
 * it and lets the call run, blocks it with the reason, or asks the user. An
 * approval may cover the same call for the rest of the session. Without a UI
 * an ask blocks, so the rules fail closed, as they do when the binary cannot
 * run. Any other tool is left to Pi.
 */

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { BINARY_NAME, judge, type Request } from "./judge.ts";

const BINARY = join(dirname(fileURLToPath(import.meta.url)), BINARY_NAME);
const ONCE = "Yes";
const SESSION = "Yes, for this session";

/** Pi's built-in file tools, and whether each writes the path it names. */
const FILE_TOOLS: Readonly<Record<string, boolean>> = {
  read: false,
  grep: false,
  find: false,
  ls: false,
  edit: true,
  write: true,
};

interface ToolCall {
  readonly toolName: string;
  readonly input: { readonly command?: unknown; readonly path?: unknown; readonly file_path?: unknown };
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

/**
 * What a tool call asks the binary, with the text the user is shown, or
 * nothing for a tool this extension does not gate. A search tool with no path
 * reads the working directory.
 */
function question(event: ToolCall, cwd: string): { request: Request; shown: string } | undefined {
  const { command, path, file_path } = event.input;
  if (event.toolName === "bash") {
    return typeof command === "string" ? { request: { commands: [command], cwd }, shown: command } : undefined;
  }
  const write = FILE_TOOLS[event.toolName];
  if (write === undefined) return undefined;
  const named = typeof path === "string" && path ? path : typeof file_path === "string" && file_path ? file_path : ".";
  // Pi's file tools accept a leading `@`, as a mention is pasted.
  const file = named.startsWith("@") ? named.slice(1) : named;
  return { request: { files: [{ path: file, write }], cwd }, shown: `${event.toolName} ${file}` };
}

/** The handler for one session: its approvals last as long as it does. */
export function gate(binary = BINARY): (event: ToolCall, ctx: Context) => Promise<Block> {
  const approved = new Set<string>();
  return async (event, ctx) => {
    const asked = question(event, ctx.cwd);
    if (!asked) return undefined;
    const verdict = await judge(binary, asked.request);
    const reason = verdict.reason ?? "shell-unwrap: the tool call needs approval";
    if (verdict.decision === "allow" || (verdict.decision === "ask" && approved.has(asked.shown))) return undefined;
    if (verdict.decision === "deny") return { block: true, reason };
    if (!ctx.hasUI) return { block: true, reason: `${reason}; there is no UI to ask in` };
    const choice = await ctx.ui.select(`${reason}\n\n  ${asked.shown}\n\nRun it?`, [ONCE, SESSION, "No"]);
    if (choice === SESSION) approved.add(asked.shown);
    return choice === ONCE || choice === SESSION ? undefined : { block: true, reason: "Blocked by the user" };
  };
}

export default function shellUnwrap(pi: Pi): void {
  pi.on("tool_call", gate());
}
