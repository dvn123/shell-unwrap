// @bun
// src/judge.ts
import { spawn } from "child_process";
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

// src/opencode.ts
var BINARY = `${import.meta.dir}/../${BINARY_NAME}`;
async function review(event, binary = BINARY) {
  if (event.action !== "shell" || event.effect === "deny")
    return;
  const verdict = await judge(binary, event.resources);
  event.effect = verdict.decision;
  if (verdict.decision === "deny" && verdict.reason)
    event.message = verdict.reason;
}
var plugin = {
  id: "shell-unwrap",
  async setup(ctx) {
    await ctx.permission.hook("evaluate", (event) => review(event));
  }
};
var opencode_default = plugin;
export {
  opencode_default as default,
  review
};
