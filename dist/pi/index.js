// src/pi.ts
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// src/judge.ts
import { spawn } from "node:child_process";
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

// src/pi.ts
var BINARY = join(dirname(fileURLToPath(import.meta.url)), BINARY_NAME);
var ONCE = "Yes";
var SESSION = "Yes, for this session";
var FILE_TOOLS = {
  read: false,
  grep: false,
  find: false,
  ls: false,
  edit: true,
  write: true
};
function question(event, cwd) {
  const { command, path, file_path } = event.input;
  if (event.toolName === "bash") {
    return typeof command === "string" ? { request: { commands: [command], cwd }, shown: command } : undefined;
  }
  const write = FILE_TOOLS[event.toolName];
  if (write === undefined)
    return;
  const named = typeof path === "string" && path ? path : typeof file_path === "string" && file_path ? file_path : ".";
  const file = named.startsWith("@") ? named.slice(1) : named;
  return { request: { files: [{ path: file, write }], cwd }, shown: `${event.toolName} ${file}` };
}
function gate(binary = BINARY) {
  const approved = new Set;
  return async (event, ctx) => {
    const asked = question(event, ctx.cwd);
    if (!asked)
      return;
    const verdict = await judge(binary, asked.request);
    const reason = verdict.reason ?? "shell-unwrap: the tool call needs approval";
    if (verdict.decision === "allow" || verdict.decision === "ask" && approved.has(asked.shown))
      return;
    if (verdict.decision === "deny")
      return { block: true, reason };
    if (!ctx.hasUI)
      return { block: true, reason: `${reason}; there is no UI to ask in` };
    const choice = await ctx.ui.select(`${reason}

  ${asked.shown}

Run it?`, [ONCE, SESSION, "No"]);
    if (choice === SESSION)
      approved.add(asked.shown);
    return choice === ONCE || choice === SESSION ? undefined : { block: true, reason: "Blocked by the user" };
  };
}
function shellUnwrap(pi) {
  pi.on("tool_call", gate());
}
export {
  shellUnwrap as default,
  gate
};
