// @bun
// src/opencode.ts
import { isAbsolute, join } from "path";

// src/judge.ts
import { spawn } from "child_process";
var BINARY_NAME = process.platform === "win32" ? "shell-unwrap.exe" : "shell-unwrap";
var TIMEOUT_MS = 1e4;
var UNAVAILABLE = "shell-unwrap could not run, so the rules were not checked";
function judge(binary, request) {
  const failed = { decision: "deny", reason: UNAVAILABLE };
  return new Promise((resolve) => {
    const child = spawn(binary, ["judge"], { stdio: ["pipe", "pipe", "ignore"], timeout: TIMEOUT_MS });
    let output = "";
    child.stdout.on("data", (chunk) => output += chunk);
    child.on("error", () => resolve(failed));
    child.on("close", (code) => {
      try {
        resolve(code === 0 ? JSON.parse(output) : failed);
      } catch {
        resolve(failed);
      }
    });
    child.stdin.on("error", () => resolve(failed));
    child.stdin.end(JSON.stringify(request));
  });
}

// src/opencode.ts
var BINARY = `${import.meta.dir}/../${BINARY_NAME}`;
var WRITES = { read: false, edit: true, external_directory: false };
var ELSEWHERE = /^[^/\\:]{2,}:[/~]/;
function file(resource, directory) {
  if (resource === "*" || ELSEWHERE.test(resource))
    return;
  return isAbsolute(resource) ? resource : join(directory, resource);
}
function normalize(text) {
  return text.replace(/\s+/g, " ").trim();
}
function matchPending(resources, pending) {
  if (resources.length === 0 || pending.length === 0)
    return;
  const normalizedResources = resources.map(normalize).filter(Boolean);
  if (normalizedResources.length === 0)
    return;
  const matches = pending.filter((call) => {
    const norm = normalize(call.command);
    return normalizedResources.every((r) => norm.includes(r));
  });
  return matches.length === 1 ? matches[0] : undefined;
}
async function review(event, binary = BINARY, directory = process.cwd(), pending = []) {
  if (event.effect === "deny")
    return;
  if (event.action === "shell") {
    const matched = matchPending(event.resources, pending);
    const commands = matched ? [matched.command] : event.resources;
    const cwd = matched?.workdir ?? directory;
    const verdict = await judge(binary, { commands, cwd });
    event.effect = verdict.decision;
    if (verdict.decision === "deny" && verdict.reason)
      event.message = verdict.reason;
    return;
  }
  const write = WRITES[event.action];
  if (write === undefined)
    return;
  const paths = event.resources.map((resource) => file(resource, directory));
  if (paths.length === 0 || paths.includes(undefined))
    return;
  const files = paths.map((path) => ({ path, write }));
  const verdict = await judge(binary, { files, cwd: directory });
  if (verdict.decision === "ask")
    return;
  event.effect = verdict.decision;
  if (verdict.decision === "deny" && verdict.reason)
    event.message = verdict.reason;
}
var SHELL_TOOLS = new Set(["shell", "bash"]);
var plugin = {
  id: "shell-unwrap",
  async setup(ctx) {
    const pending = [];
    const byCall = new Map;
    const tool = ctx.tool;
    if (tool?.hook) {
      await tool.hook("execute.before", (event) => {
        if (!SHELL_TOOLS.has(String(event.tool ?? "")))
          return;
        const input = event.input;
        if (typeof input?.command !== "string")
          return;
        const entry = {
          command: input.command,
          workdir: typeof input.workdir === "string" && input.workdir !== "" ? input.workdir : undefined
        };
        pending.push(entry);
        const key = event.callID ?? event.callId ?? event.id ?? entry;
        byCall.set(key, entry);
      });
      await tool.hook("execute.after", (event) => {
        const key = event.callID ?? event.callId ?? event.id;
        const entry = key !== undefined ? byCall.get(key) : pending[0];
        if (!entry)
          return;
        if (key !== undefined)
          byCall.delete(key);
        const idx = pending.indexOf(entry);
        if (idx !== -1)
          pending.splice(idx, 1);
      });
    }
    await ctx.permission.hook("evaluate", (event) => review(event, BINARY, ctx.location.directory, pending));
  }
};
var opencode_default = plugin;
export {
  opencode_default as default,
  matchPending,
  review
};
