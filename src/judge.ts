/**
 * Asks the `shell-unwrap` binary for the whole decision on shell commands:
 * its `judge` host reads the rules in the `shell-unwrap.json` beside it.
 */

import { spawn } from "node:child_process";

export interface Verdict {
  readonly decision: "allow" | "ask" | "deny";
  readonly reason?: string;
}

/** Named as coding-agent-sync installs it: `shell-unwrap.exe` on Windows. */
export const BINARY_NAME = process.platform === "win32" ? "shell-unwrap.exe" : "shell-unwrap";

const TIMEOUT_MS = 10_000;
const UNAVAILABLE = "shell-unwrap could not run, so the shell rules were not checked";

/** The binary's verdict for the commands; a deny when it cannot run, so the rules fail closed. */
export function judge(binary: string, commands: readonly string[], cwd?: string): Promise<Verdict> {
  const failed: Verdict = { decision: "deny", reason: UNAVAILABLE };
  return new Promise((resolve) => {
    const child = spawn(binary, ["judge"], { stdio: ["pipe", "pipe", "ignore"], timeout: TIMEOUT_MS });
    let output = "";
    child.stdout.on("data", (chunk) => (output += chunk));
    child.on("error", () => resolve(failed));
    child.on("close", (code) => {
      try {
        resolve(code === 0 ? (JSON.parse(output) as Verdict) : failed);
      } catch {
        resolve(failed);
      }
    });
    child.stdin.on("error", () => resolve(failed));
    child.stdin.end(JSON.stringify({ commands, cwd }));
  });
}
