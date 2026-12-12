/**
 * OpenCode plugin: shell-unwrap is OpenCode's shell and file policy. The
 * compiled OpenCode rules only ask for every shell command, read and edit,
 * and this plugin answers each evaluation with the binary's decision. The
 * binary sits one directory above the plugin, beside the `shell-unwrap.json`
 * that holds the rules.
 *
 * A shell evaluation takes the decision for the commands OpenCode found:
 * allow, ask, or deny with the reason. Any other shell rule of an agent or
 * session is replaced by it.
 *
 * A `read`, `edit` or `external_directory` evaluation takes the decision of
 * the path rules for its files: an allow or a deny decides it, and an ask
 * leaves OpenCode's own effect, so a rule of an agent or session, or an
 * approval the user saved, still allows what the path rules do not decide.
 * A path on another machine (`name:/path`) and the `*` of a command OpenCode
 * could not analyze stay with OpenCode's own rules.
 *
 * OpenCode's own deny stands: it never reaches the plugin.
 */

import { isAbsolute, join } from "node:path";
import type { Plugin } from "@opencode/plugin";
import type { Permission } from "@opencode/schema/permission";
import { BINARY_NAME, judge } from "./judge.ts";

export interface Evaluation {
  readonly action: string;
  readonly resources: readonly string[];
  effect: Permission.Effect;
  message?: string;
}

const BINARY = `${import.meta.dir}/../${BINARY_NAME}`;

/** Whether each file action writes its files. */
const WRITES: Readonly<Record<string, boolean>> = { read: false, edit: true, external_directory: false };

/** `name:/path` or `name:~/path`, OpenCode's spelling of a path on another machine; not a Windows drive. */
const ELSEWHERE = /^[^/\\:]{2,}:[/~]/;

/**
 * The file a resource names, or undefined when it names none here. OpenCode
 * gives a file inside the session directory relative to it, with a leading
 * `./` when it could read as a machine path, and any other file absolute. An
 * external directory arrives as `<directory>/*`, which stands for a file in
 * it.
 */
function file(resource: string, directory: string): string | undefined {
  if (resource === "*" || ELSEWHERE.test(resource)) return undefined;
  return isAbsolute(resource) ? resource : join(directory, resource);
}

export interface ShellCall {
  readonly command: string;
  readonly workdir?: string;
}

/** Normalizes whitespace so OpenCode's scanned resources match the raw script they came from. */
function normalize(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

/**
 * Finds the unique active raw shell call that produced `resources`, or undefined
 * when none or more than one matches (falling back to judging `resources` directly).
 */
export function matchPending(resources: readonly string[], pending: readonly ShellCall[]): ShellCall | undefined {
  if (resources.length === 0 || pending.length === 0) return undefined;
  const normalizedResources = resources.map(normalize).filter(Boolean);
  if (normalizedResources.length === 0) return undefined;
  const matches = pending.filter((call) => {
    const norm = normalize(call.command);
    return normalizedResources.every((r) => norm.includes(r));
  });
  return matches.length === 1 ? matches[0] : undefined;
}

/**
 * Judges one evaluation in place, for a session in `directory`; it denies
 * when the binary cannot run. When `pending` holds the unique active raw shell
 * script from `tool.execute.before`, judges the full script (preserving loop
 * and variable bindings) in its working directory.
 */
export async function review(
  event: Evaluation,
  binary = BINARY,
  directory = process.cwd(),
  pending: readonly ShellCall[] = [],
): Promise<void> {
  if (event.effect === "deny") return;
  if (event.action === "shell") {
    const matched = matchPending(event.resources, pending);
    const commands = matched ? [matched.command] : event.resources;
    const cwd = matched?.workdir ?? directory;
    const verdict = await judge(binary, { commands, cwd });
    event.effect = verdict.decision;
    if (verdict.decision === "deny" && verdict.reason) event.message = verdict.reason;
    return;
  }
  const write = WRITES[event.action];
  if (write === undefined) return;
  const paths = event.resources.map((resource) => file(resource, directory));
  if (paths.length === 0 || paths.includes(undefined)) return;
  const files = paths.map((path) => ({ path: path as string, write }));
  const verdict = await judge(binary, { files, cwd: directory });
  if (verdict.decision === "ask") return;
  event.effect = verdict.decision;
  if (verdict.decision === "deny" && verdict.reason) event.message = verdict.reason;
}

const SHELL_TOOLS = new Set(["shell", "bash"]);

const plugin: Plugin.Plugin = {
  id: "shell-unwrap",
  async setup(ctx) {
    const pending: ShellCall[] = [];
    const byCall = new Map<unknown, ShellCall>();
    const tool = (
      ctx as { tool?: { hook: (name: string, fn: (event: Record<string, unknown>) => void) => Promise<unknown> } }
    ).tool;
    if (tool?.hook) {
      await tool.hook("execute.before", (event) => {
        if (!SHELL_TOOLS.has(String(event.tool ?? ""))) return;
        const input = event.input as { command?: unknown; workdir?: unknown } | undefined;
        if (typeof input?.command !== "string") return;
        const entry: ShellCall = {
          command: input.command,
          workdir: typeof input.workdir === "string" && input.workdir !== "" ? input.workdir : undefined,
        };
        pending.push(entry);
        const key = event.callID ?? event.callId ?? event.id ?? entry;
        byCall.set(key, entry);
      });
      await tool.hook("execute.after", (event) => {
        const key = event.callID ?? event.callId ?? event.id;
        const entry = key !== undefined ? byCall.get(key) : pending[0];
        if (!entry) return;
        if (key !== undefined) byCall.delete(key);
        const idx = pending.indexOf(entry);
        if (idx !== -1) pending.splice(idx, 1);
      });
    }
    await ctx.permission.hook("evaluate", (event) => review(event, BINARY, ctx.location.directory, pending));
  },
};

export default plugin;
