/**
 * Asks the `shell-unwrap` binary for the whole decision on a tool call:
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
const UNAVAILABLE = "shell-unwrap could not run, so the rules were not checked";

/** What a host asks about one tool call; see the `judge` host of the binary. */
export interface Request {
  readonly commands?: readonly string[];
  readonly files?: readonly { readonly path: string; readonly write: boolean }[];
  readonly tool?: "webfetch" | "websearch";
  readonly cwd?: string;
}

/** The binary's verdict for the request; a deny when it cannot run, so the rules fail closed. */
export function judge(binary: string, request: Request): Promise<Verdict> {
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
    child.stdin.end(JSON.stringify(request));
  });
}
