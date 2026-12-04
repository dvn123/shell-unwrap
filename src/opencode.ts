/**
 * OpenCode plugin: shell-unwrap is OpenCode's whole shell policy. The compiled
 * OpenCode rules only ask for every shell command, and this plugin answers
 * each evaluation with the binary's decision for the commands OpenCode found:
 * allow, ask, or deny with the reason. The binary sits one directory above the
 * plugin, beside the `shell-unwrap.json` that holds the rules.
 *
 * OpenCode's own deny stands: it never reaches the plugin. Any other shell
 * rule of an agent or session is replaced by the binary's decision.
 */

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

/** Judges one evaluation in place; it denies when the binary cannot run. */
export async function review(event: Evaluation, binary = BINARY): Promise<void> {
  if (event.action !== "shell" || event.effect === "deny") return;
  const verdict = await judge(binary, event.resources);
  event.effect = verdict.decision;
  if (verdict.decision === "deny" && verdict.reason) event.message = verdict.reason;
}

const plugin: Plugin.Plugin = {
  id: "shell-unwrap",
  async setup(ctx) {
    await ctx.permission.hook("evaluate", (event) => review(event));
  },
};

export default plugin;
