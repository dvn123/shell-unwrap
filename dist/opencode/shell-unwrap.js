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
async function review(event, binary = BINARY, directory = process.cwd()) {
  if (event.effect === "deny")
    return;
  if (event.action === "shell") {
    const verdict = await judge(binary, { commands: event.resources });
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
var plugin = {
  id: "shell-unwrap",
  async setup(ctx) {
    await ctx.permission.hook("evaluate", (event) => review(event, BINARY, ctx.location.directory));
  }
};
var opencode_default = plugin;
export {
  opencode_default as default,
  review
};
