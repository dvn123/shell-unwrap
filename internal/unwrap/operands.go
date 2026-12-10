package unwrap

import (
	"slices"
	"strings"
)

// What a run-time word can be, read from the program's grammar: an operand
// after a `--` that ends its options, or an argument that no rule for
// another subcommand can read.

// optionsEnd is the index of a `--` that ends a program's options, or -1. It
// must not be an option's value: in `rg -e -- $f` it is the pattern -e takes,
// and $f may still be `--pre=sh`. So the word before it is literal, and, for
// a program whose value options programs.yaml does not list, not an option.
func optionsEnd(words []string) int {
	parsed := parse(words)
	if parsed == nil || !parsed.Grammar.EndsOptions || parsed.End == -1 {
		return -1
	}
	before := words[parsed.End-1]
	if runTime(before) || parsed.Grammar.Values == nil && strings.HasPrefix(before, "-") {
		return -1
	}
	return parsed.End
}

// positional marks Positional the run-time parts after a `--` that ends the
// program's options, which it reads as operands, so they hold no option a
// guard could name. It returns the mark for the input `xargs` appends:
// Positional when it lands after that `--`, else Wild.
func positional(words []string) ([]string, string) {
	end := optionsEnd(words)
	if end == -1 {
		return words, Wild
	}
	out := slices.Clone(words)
	input := Wild
	for index := end + 1; index < len(out); index++ {
		out[index] = mark(out[index], Positional)
		if strings.Contains(out[index], XargsInput) {
			input = Positional
		}
	}
	return out, input
}

// useOperands is the deny for a command that only a run-time word that may be
// an option keeps from running: `--` before such words settles it.
const useOperands = "shell-unwrap: a run-time word may be read as an option; put run-time paths and patterns after `--` (`rg -n x -- \"$f\"`, `xargs rg -l x --`)"

// operands is positional as if a `--` stood before the run-time words: each
// run-time word of a program that ends its options at `--` read as an
// operand, except one that starts with a literal `-`, an option `--` would not
// move. It asks whether such a `--` would settle the guards.
func operands(words []string) ([]string, string) {
	program := grammar(words[0])
	if program == nil || !program.EndsOptions || slices.Contains(words, "--") {
		return positional(words)
	}
	out := slices.Clone(words)
	for index := 1; index < len(out); index++ {
		if !strings.HasPrefix(out[index], "-") {
			out[index] = mark(out[index], Positional)
		}
	}
	return out, Positional
}

// mark is a word with its run-time parts marked as.
func mark(word, as string) string {
	for _, from := range []string{Wild, OneWord, SingleArg} {
		word = strings.ReplaceAll(word, from, as)
	}
	return word
}

// selector is what decides which of a program's rules a command can meet:
// Prefix names the grammar (`git`, `uv run`), Head the literal word after it
// that selects what runs (git's subcommand, the command uv run starts), From
// the word index where operands after Head start, and Opaque the words with
// every run-time part after Head, and every path before it, marked Opaque,
// since a rule for another Head cannot read them. Settings is whether the
// grammar bounds where settings are read (git's reads_settings, or read-only
// `git config --get`), so a rule about text inside a word cannot read operands
// after From.
type selector struct {
	Opaque       []string
	Prefix, Head string
	From         int
	Settings     bool
}

// gitConfigReadOnly is whether a `git config` invocation only reads config
// (explicit read flag/subcommand and no mutating flag/subcommand).
func gitConfigReadOnly(words []string, subAt int) bool {
	if subAt < 0 || subAt >= len(words) || words[subAt] != "config" {
		return false
	}
	hasRead := false
	for i := subAt + 1; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			break
		}
		if runTime(w) {
			return false
		}
		name, _, _ := strings.Cut(w, "=")
		switch name {
		case "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l":
			hasRead = true
		case "get", "list":
			if i == subAt+1 {
				hasRead = true
			}
		case "--add", "--replace-all", "--unset", "--unset-all", "--edit", "-e", "--rename-section", "--remove-section":
			return false
		case "set", "unset", "edit", "rename-section", "remove-section":
			if i == subAt+1 {
				return false
			}
		}
	}
	return hasRead
}

// selected is the selector of a command, or false when nothing literal
// selects what runs, or a setting option holds a run-time value. Git's
// subcommand counts whenever it is a builtin (which no alias can replace);
// Settings is true only when that builtin does not read settings or transports
// from its operands, so text rules like `git*ext::*` still guard `git fetch`.
func selected(words []string) (selector, bool) {
	parsed := parse(words)
	if parsed == nil || parsed.Subcommand == -1 || runTime(words[parsed.Subcommand]) {
		return selector{}, false
	}
	program, subcommand := grammar(words[0]), words[parsed.Subcommand]
	sub := program.Subcommands[subcommand]
	out := slices.Clone(words)
	hasSubSetting := false
	for _, option := range parsed.Options {
		owner := program
		if option.At > parsed.Subcommand {
			if sub == nil {
				break
			}
			owner = sub
		}
		switch owner.role(option.Name) {
		case "setting":
			if runTime(option.Value) {
				return selector{}, false
			}
			if option.At > parsed.Subcommand {
				hasSubSetting = true
			}
		case "directory", "path", "repository":
			out[option.ValueAt] = mark(out[option.ValueAt], Opaque)
		}
	}
	found := selector{
		Opaque:   out,
		Prefix:   Basename(words[0]),
		Settings: len(program.ReadsSettings) > 0 && !hasSubSetting && (!slices.Contains(program.ReadsSettings, subcommand) || gitConfigReadOnly(words, parsed.Subcommand)),
	}
	from := parsed.Subcommand + 1
	switch {
	case slices.Contains(program.Builtins, subcommand):
		found.Head = subcommand
	case parsed.Command != -1 && !runTime(words[parsed.Command]):
		found.Prefix += " " + subcommand
		found.Head = words[parsed.Command]
		from = parsed.Command + 1
	default:
		return selector{}, false
	}
	found.From = from
	for index := from; index < len(out); index++ {
		out[index] = mark(out[index], Opaque)
	}
	return found, true
}

// stripSQLStrings replaces the interior of single- and double-quoted SQL string
// literals (including BigQuery triple-quoted and raw strings) with empty quotes
// so SQL keywords inside string data do not trigger bq query write denies.
// Fails closed: if any quote is unclosed, returns s unchanged.
func stripSQLStrings(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for i < len(s) {
		ch := s[i]
		if ch != '\'' && ch != '"' {
			out.WriteByte(ch)
			i++
			continue
		}
		raw := i > 0 && (s[i-1] == 'r' || s[i-1] == 'R')
		delim := s[i : i+1]
		if i+3 <= len(s) && s[i+1] == ch && s[i+2] == ch {
			delim = s[i : i+3]
		}
		out.WriteString(delim)
		i += len(delim)
		closed := false
		for i < len(s) {
			if !raw && s[i] == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if strings.HasPrefix(s[i:], delim) {
				out.WriteString(delim)
				i += len(delim)
				closed = true
				break
			}
			i++
		}
		if !closed {
			return s
		}
	}
	return out.String()
}

// stripBqQueryStrings returns a copy of words with SQL string literals stripped
// from `bq query` operands, or words unchanged when not a `bq query` command.
func stripBqQueryStrings(words []string) []string {
	if len(words) < 2 || Basename(words[0]) != "bq" {
		return words
	}
	parsed := parse(words)
	if parsed == nil || parsed.Subcommand == -1 || words[parsed.Subcommand] != "query" || len(parsed.Operands) == 0 {
		return words
	}
	out := slices.Clone(words)
	for _, idx := range parsed.Operands {
		if !runTime(out[idx]) {
			out[idx] = stripSQLStrings(out[idx])
		}
	}
	return out
}

// ruleForOtherHead is whether pattern names a subcommand head after prefix
// that cannot match head (`credential` in `git -* credential fill *`, `api`
// in `databricks -* api get*`, or `config` in `git -* config*alias.*`).
func ruleForOtherHead(pattern, prefix, head string) bool {
	if head == "" {
		return false
	}
	tokens, words := strings.Fields(pattern), strings.Fields(prefix)
	if len(words) == 0 || len(tokens) < len(words) || !slices.Equal(tokens[:len(words)], words) {
		return false
	}
	for _, token := range tokens[len(words):] {
		switch {
		case token == "*" || strings.HasPrefix(token, "-"):
			continue
		case strings.ContainsAny(token, "*?["):
			// A text rule on a subcommand compiles to `<subcommand>*<text>*`.
			// If the literal prefix before the first glob character cannot
			// begin `head`, this rule targets another subcommand.
			i := strings.IndexAny(token, "*?[")
			return i > 0 && !strings.HasPrefix(head, token[:i])
		default:
			return token != head
		}
	}
	return false
}

// textRule is whether a rule matches text inside a word, as a `text`
// predicate compiles (`git*core.pager*`, `git -* config*alias.*`), rather
// than whole words (`git -* push * --force *`).
func textRule(pattern string) bool {
	for _, token := range strings.Fields(pattern) {
		if token != "*" && token != "-*" && strings.Contains(token, "*") {
			return true
		}
	}
	return false
}

// runTime is whether a value holds any part decided at run time.
func runTime(value string) bool {
	return strings.ContainsAny(value, wilds) || strings.Contains(value, XargsInput)
}
