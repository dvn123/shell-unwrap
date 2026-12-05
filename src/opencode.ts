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

/**
 * Judges one evaluation in place, for a session in `directory`; it denies
 * when the binary cannot run.
 */
export async function review(event: Evaluation, binary = BINARY, directory = process.cwd()): Promise<void> {
  if (event.effect === "deny") return;
  if (event.action === "shell") {
    const verdict = await judge(binary, { commands: event.resources });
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

const plugin: Plugin.Plugin = {
  id: "shell-unwrap",
  async setup(ctx) {
    await ctx.permission.hook("evaluate", (event) => review(event, BINARY, ctx.location.directory));
  },
};

export default plugin;
