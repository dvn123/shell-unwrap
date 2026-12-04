package unwrap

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
	if result := r.Verdict(script, cwd); result.decision == "deny" {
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

// WholeOf is the decision for commands a host hands over one by one, as
// OpenCode does for the commands it finds in a script: a deny before an ask
// before an allow, each with the first command's reason.
func (r Rules) WholeOf(commands []string, cwd string) Decision {
	found := map[string]Decision{}
	for _, command := range commands {
		decision := r.Whole(command, cwd)
		if _, seen := found[decision.Decision]; !seen {
			found[decision.Decision] = decision
		}
	}
	for _, kind := range strictness {
		if decision, ok := found[kind]; ok {
			return decision
		}
	}
	return Decision{Decision: "ask", Reason: "shell-unwrap: no command"}
}
