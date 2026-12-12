// Command shell-unwrap applies shell permission rules to wrapped commands as
// an Antigravity, Claude Code or Codex hook, and as the whole command policy
// of the OpenCode plugin and the Pi extension. The host is the first argument
// rather than read from the payload: a payload that fails to parse cannot name
// its host, and the hosts fail differently, Claude by asking, Codex by
// denying, and Antigravity by blocking the call.
//
//	shell-unwrap antigravity|claude|codex      a hook: event on stdin, decision on stdout
//	shell-unwrap codex-permission              the Codex PermissionRequest hook: approves or refuses where the rules are certain
//	shell-unwrap judge                         {"commands", "files", "tool", "cwd"} on stdin, {"decision", "reason"} on stdout
//	shell-unwrap spellings [COMMAND...]        every spelling the guards read in each argument, or each command in a JSON array on stdin
//	shell-unwrap decide HOST SETTINGS          a host's decision for each {script, cwd} in a JSON array on stdin
//	shell-unwrap why SETTINGS CWD              each stdin line's decision, its message, and why it is not allowed
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/dvn123/shell-unwrap/internal/unwrap"
)

const (
	rulesFile = "shell-unwrap.json"
	failed    = "shell-unwrap: the hook failed, so its guards were not checked"
)

var hosts = map[string]func() error{
	"antigravity":      antigravity,
	"claude":           claude,
	"codex":            codex,
	"codex-permission": codexPermission,
	"judge":            judge,
	"spellings":        spellings,
	"decide":           decide,
	"why":              why,
}

func main() {
	if len(os.Args) < 2 || hosts[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: shell-unwrap antigravity|claude|codex|codex-permission|judge|spellings|decide|why")
		os.Exit(2)
	}
	if err := hosts[os.Args[1]](); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// here is the directory of the binary, with symlinks resolved.
func here() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return "", err
	}
	return filepath.Dir(path), nil
}

func write(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}

type hookEvent struct {
	ToolName  string `json:"tool_name"`
	ToolInput struct {
		Command *string `json:"command"`
	} `json:"tool_input"`
	Cwd            string `json:"cwd"`
	PermissionMode string `json:"permission_mode"`
}

type hookOutput struct {
	HookEventName string `json:"hookEventName"`
	unwrap.Decision
}

func readEvent(event any) error {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, event)
}

// claudeShellTools are the Claude Code tools whose `command` runs in the Bash
// tool's shell under its permission rules. Monitor streams a command's stdout
// as events; its WebSocket form carries no command and is left to Claude.
var claudeShellTools = []string{"Bash", "Monitor"}

// claude is the Claude Code PreToolUse hook. It reads the rules from the
// Claude root, the parent of the `hooks/` directory it sits in.
func claude() error {
	var event hookEvent
	decision := func() *unwrap.Decision {
		if err := readEvent(&event); err != nil {
			return &unwrap.Decision{Decision: "ask", Reason: failed}
		}
		if !slices.Contains(claudeShellTools, event.ToolName) || event.ToolInput.Command == nil {
			return nil
		}
		dir, err := here()
		if err != nil {
			return &unwrap.Decision{Decision: "ask", Reason: failed}
		}
		root := filepath.Dir(dir)
		rules, err := unwrap.LoadRules(filepath.Join(root, "settings.json"), filepath.Join(root, rulesFile))
		if err != nil {
			return &unwrap.Decision{Decision: "ask", Reason: failed}
		}
		cwd := event.Cwd
		if cwd == "" {
			cwd, _ = os.Getwd()
		}
		return rules.Decide(*event.ToolInput.Command, cwd)
	}()
	// Bypass mode skips Claude Code's prompts, but not a hook's ask. Its denies
	// still apply, as Claude Code's own deny rules do.
	prompts := decision != nil && (decision.Decision == "ask" || decision.Advice)
	if decision == nil || prompts && event.PermissionMode == "bypassPermissions" {
		return nil
	}
	return write(map[string]hookOutput{"hookSpecificOutput": {"PreToolUse", *decision}})
}

// codex is the Codex PreToolUse hook, which the Pi extension also runs. It
// only denies: Codex rejects an ask from this hook. It denies when it cannot
// read its rules or fails, except in bypass mode.
func codex() error {
	var event hookEvent
	reason := func() string {
		if err := readEvent(&event); err != nil {
			return failed
		}
		if event.ToolName != "Bash" || event.ToolInput.Command == nil {
			return ""
		}
		rules, err := besideRules()
		if err != nil {
			return failed
		}
		return rules.CodexDenial(*event.ToolInput.Command, workingDirectory(event.Cwd))
	}()
	if reason == "" || reason == failed && event.PermissionMode == "bypassPermissions" {
		return nil
	}
	return write(map[string]hookOutput{"hookSpecificOutput": {"PreToolUse", unwrap.Decision{Decision: "deny", Reason: reason}}})
}

// codexPermission is the Codex PermissionRequest hook, which Codex runs when
// it is about to ask the user, as for a command that must leave its sandbox.
// It answers for the user where the rules are certain: an allow approves the
// command and a deny refuses it. Anything else, a failure included, prints
// nothing, so Codex asks as usual.
func codexPermission() error {
	var event hookEvent
	if err := readEvent(&event); err != nil || event.ToolName != "Bash" || event.ToolInput.Command == nil {
		return nil //nolint:nilerr // a failure prints nothing, so Codex asks as usual
	}
	rules, err := besideRules()
	if err != nil {
		return nil //nolint:nilerr // a failure prints nothing, so Codex asks as usual
	}
	decision := rules.Whole(*event.ToolInput.Command, workingDirectory(event.Cwd))
	behavior := map[string]any{"behavior": decision.Decision}
	switch decision.Decision {
	case "deny":
		behavior["message"] = decision.Reason
	case "allow":
	default:
		return nil
	}
	return write(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PermissionRequest", "decision": behavior}})
}

// besideRules reads the rules and policy from the `shell-unwrap.json` beside
// the binary.
func besideRules() (unwrap.Rules, error) {
	dir, err := here()
	if err != nil {
		return unwrap.Rules{}, err
	}
	path := filepath.Join(dir, rulesFile)
	return unwrap.LoadRules(path, path)
}

// verdict is a decision as Antigravity, the OpenCode plugin and the Pi
// extension read it.
type antigravityVerdict struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// antigravity is the Antigravity PreToolUse hook, loaded from
// `~/.gemini/config/hooks.json`, with the rules beside it. It decides a
// `run_command` call by the command rules, a file tool's call by the path
// rules, and a `search_web` call by the web search rule. Any other tool, and a
// file tool that names no path, gets `allow`,
// which defers to Antigravity's own rules. An error blocks the tool call, so
// its guards fail closed.
func antigravity() error {
	var event struct {
		ToolCall struct {
			Name string         `json:"name"`
			Args map[string]any `json:"args"`
		} `json:"toolCall"`
		Cwd string `json:"cwd"`
	}
	if err := readEvent(&event); err != nil {
		return err
	}
	argument := func(key string) string {
		text, _ := event.ToolCall.Args[key].(string)
		return text
	}
	verdict := antigravityVerdict{Decision: "allow"}
	decide := func(judge func(rules unwrap.Rules) unwrap.Decision) error {
		rules, err := besideRules()
		if err != nil {
			return err
		}
		decision := judge(rules)
		verdict = antigravityVerdict{decision.Decision, decision.Reason}
		return nil
	}
	cwd := workingDirectory(event.Cwd)
	file, isFile := antigravityFileTools[event.ToolCall.Name]
	switch {
	case event.ToolCall.Name == "run_command" && argument("CommandLine") != "":
		if from := argument("Cwd"); from != "" {
			cwd = from
		}
		if err := decide(func(rules unwrap.Rules) unwrap.Decision {
			return rules.AntigravityDecision(argument("CommandLine"), cwd)
		}); err != nil {
			return err
		}
	case isFile && argument(file.path) != "":
		if err := decide(func(rules unwrap.Rules) unwrap.Decision {
			return rules.AntigravityFile(argument(file.path), file.write, cwd)
		}); err != nil {
			return err
		}
	case event.ToolCall.Name == "search_web":
		if err := decide(unwrap.Rules.AntigravitySearch); err != nil {
			return err
		}
	}
	return write(verdict)
}

// antigravityFileTools are Antigravity's tools that read or write the file or
// directory one argument names: the CLI's `read_file`, `write_file` and
// `edit_file`, and those its hooks reference lists for the App.
var antigravityFileTools = map[string]struct {
	path  string
	write bool
}{
	"read_file":                  {"Path", false},
	"write_file":                 {"Path", true},
	"edit_file":                  {"Path", true},
	"view_file":                  {"AbsolutePath", false},
	"list_dir":                   {"DirectoryPath", false},
	"find_by_name":               {"SearchDirectory", false},
	"grep_search":                {"SearchPath", false},
	"write_to_file":              {"TargetFile", true},
	"replace_file_content":       {"TargetFile", true},
	"multi_replace_file_content": {"TargetFile", true},
}

// judge is the whole command policy of a host with no shell rules of its
// own: the OpenCode plugin, which hands over the commands it found in a
// script, and the Pi extension, which hands over the script. It reads the
// rules beside the binary and answers allow, ask or deny; an error leaves the
// caller to fail closed.
func judge() error {
	var request unwrap.Request
	if err := readEvent(&request); err != nil {
		return err
	}
	rules, err := besideRules()
	if err != nil {
		return err
	}
	request.Cwd = workingDirectory(request.Cwd)
	decision := rules.Answer(request)
	return write(antigravityVerdict{decision.Decision, decision.Reason})
}

// spellings prints each argument's peel as a map: every spelling the guards
// read in it, as text. With no arguments it reads a JSON array of commands on
// stdin and prints their peels as an array in order, as coding-agent-sync's
// capability audit asks.
func spellings() error {
	if len(os.Args) == 2 {
		var commands []string
		if err := readEvent(&commands); err != nil {
			return err
		}
		found := make([][]string, len(commands))
		for i, command := range commands {
			found[i] = append([]string{}, unwrap.Peeled(command)...)
		}
		return write(found)
	}
	found := map[string][]string{}
	for _, command := range os.Args[2:] {
		found[command] = append([]string{}, unwrap.Peeled(command)...)
	}
	return write(found)
}

// decide judges each `{"script", "cwd"}` in the JSON array on stdin as the
// host does under a settings or rules file, and prints the decisions in
// order: allow, ask, or deny, or null to leave the command to the host.
func decide() error {
	if len(os.Args) < 4 {
		return errors.New("usage: shell-unwrap decide claude|codex SETTINGS < items")
	}
	host, settings := os.Args[2], os.Args[3]
	rules, err := unwrap.LoadRules(settings, filepath.Join(filepath.Dir(settings), rulesFile))
	if err != nil {
		return err
	}
	var items []struct {
		Script string `json:"script"`
		Cwd    string `json:"cwd"`
	}
	if err := readEvent(&items); err != nil {
		return err
	}
	decisions := make([]*string, len(items))
	for i, item := range items {
		var found *unwrap.Decision
		switch host {
		case "claude":
			found = rules.Decide(item.Script, item.Cwd)
		case "codex":
			if reason := rules.CodexDenial(item.Script, item.Cwd); reason != "" {
				found = &unwrap.Decision{Decision: "deny", Reason: reason}
			}
		default:
			return fmt.Errorf("unknown host %q", host)
		}
		if found != nil {
			decisions[i] = &found.Decision
		}
	}
	return write(decisions)
}

// why judges each stdin line as a Claude Code command under a settings file
// and prints the decision and, for a command not allowed, why.
func why() error {
	if len(os.Args) < 4 {
		return errors.New("usage: shell-unwrap why SETTINGS CWD < commands")
	}
	rules, err := unwrap.LoadRules(os.Args[2], filepath.Join(filepath.Dir(os.Args[2]), rulesFile))
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1<<20), 1<<24)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var script string
		if err := json.Unmarshal(scanner.Bytes(), &script); err != nil {
			return err
		}
		decision, message, reason := "abstain", "", ""
		if d := rules.Decide(script, os.Args[3]); d != nil {
			decision, message = d.Decision, d.Reason
		}
		if decision != "allow" {
			reason = rules.Why(script, os.Args[3])
		}
		if err := encoder.Encode(map[string]string{"decision": decision, "message": message, "why": reason}); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// workingDirectory is the event's working directory, or the hook's own.
func workingDirectory(cwd string) string {
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	return cwd
}
