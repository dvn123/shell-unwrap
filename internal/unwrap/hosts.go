package unwrap

import (
	"os"
	"path/filepath"
	"strings"
)

// What each kind of host takes from the hook. Claude Code takes Decide: an
// allow, an ask, a deny, or nothing, since its own rules also decide. Codex
// takes only a deny. The others have no shell rules of their own, so the hook
// is their whole command policy.

// CodexDenial is the reason Codex denies script, or "": Codex takes only a
// deny from the hook. It applies the guards to every command as written, then
// the deny the zsh analysis is certain of.
func (r Rules) CodexDenial(script, cwd string) string {
	for _, command := range Guarded(script) {
		if message := r.Denied(command); message != "" {
			return message
		}
	}
	if result := r.scriptVerdict(script, cwd); result.decision == "deny" {
		return result.message
	}
	return ""
}

// Whole is the decision for script where the hook is the whole command
// policy: Decide, except that a command it leaves to the host asks, with why
// it is not allowed.
func (r Rules) Whole(script, cwd string) Decision {
	decision, why := r.decideWithReason(script, cwd)
	if decision == nil {
		return Decision{Decision: "ask", Reason: why}
	}
	return *decision
}

// strictness orders decisions, the one that wins first.
var strictness = []string{"deny", "ask", "allow"}

// Request is what a host asks about one tool call: the shell commands it
// runs, the files it reads or writes, and the web tool it is ("webfetch" or
// "websearch"), in the session's working directory.
type Request struct {
	Commands []string `json:"commands"`
	Files    []struct {
		Path  string `json:"path"`
		Write bool   `json:"write"`
	} `json:"files"`
	Tool string `json:"tool"`
	Cwd  string `json:"cwd"`
}

// Answer is the decision for a request: a deny before an ask before an
// allow, each with the first reason. A command is decided as Whole decides
// it; a file by the Read and Edit rules, a relative path from the working
// directory; a web tool by its own rule. What no rule decides asks.
func (r Rules) Answer(request Request) Decision {
	found := map[string]Decision{}
	keep := func(decision Decision) {
		if _, seen := found[decision.Decision]; !seen {
			found[decision.Decision] = decision
		}
	}
	for _, command := range request.Commands {
		keep(r.Whole(command, request.Cwd))
	}
	for _, file := range request.Files {
		path := file.Path
		if path == "~" || strings.HasPrefix(path, "~/") {
			home, _ := os.UserHomeDir()
			path = home + path[1:]
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(request.Cwd, path)
		}
		result := r.fileVerdict(Access{Path: path, Read: !file.Write, Write: file.Write}, path, request.Cwd, "the tool call to")
		if result.decision == "" {
			result = verdict{"ask", "shell-unwrap: " + result.message}
		}
		keep(Decision{Decision: result.decision, Reason: result.message})
	}
	if request.Tool != "" {
		decision, ok := r.Tools[request.Tool]
		if !ok {
			decision = "ask"
		}
		keep(Decision{Decision: decision, Reason: "shell-unwrap: the " + request.Tool + " rule"})
	}
	for _, kind := range strictness {
		if decision, ok := found[kind]; ok {
			return decision
		}
	}
	return Decision{Decision: "ask", Reason: "shell-unwrap: nothing to judge"}
}
