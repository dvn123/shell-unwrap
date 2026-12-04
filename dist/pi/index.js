// src/pi.ts
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// src/judge.ts
import { spawn } from "node:child_process";
var BINARY_NAME = process.platform === "win32" ? "shell-unwrap.exe" : "shell-unwrap";
var TIMEOUT_MS = 1e4;
var UNAVAILABLE = "shell-unwrap could not run, so the shell rules were not checked";
function judge(binary, commands, cwd) {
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
    child.stdin.end(JSON.stringify({ commands, cwd }));
  });
}

// src/pi.ts
var BINARY = join(dirname(fileURLToPath(import.meta.url)), BINARY_NAME);
var ONCE = "Yes";
var SESSION = "Yes, for this session";
function gate(binary = BINARY) {
  const approved = new Set;
  return async (event, ctx) => {
    const command = event.input.command;
    if (event.toolName !== "bash" || typeof command !== "string")
      return;
    const verdict = await judge(binary, [command], ctx.cwd);
    const reason = verdict.reason ?? "shell-unwrap: the command needs approval";
    if (verdict.decision === "allow" || verdict.decision === "ask" && approved.has(command))
      return;
    if (verdict.decision === "deny")
      return { block: true, reason };
    if (!ctx.hasUI)
      return { block: true, reason: `${reason}; there is no UI to ask in` };
    const choice = await ctx.ui.select(`${reason}

  ${command}

Run it?`, [ONCE, SESSION, "No"]);
    if (choice === SESSION)
      approved.add(command);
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
