package unwrap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Rule is one command rule pattern and the reason its deny names, if any.
type Rule struct {
	Pattern string
	Reason  string
}

// bucket holds rules by the literal first word of their pattern; "" holds
// the rest.
type bucket map[string][]Rule

// Rules is a host's command rules and the directories Claude Code lets
// commands work in.
type Rules struct {
	Allow, Ask, Deny bucket
	SecretNames      []*regexp.Regexp
	Directories      []string
	// Paths are the Read and Edit rules, and Root the settings file's
	// directory, which anchors a rule written `/path`.
	Paths []PathRule
	Root  string
	// Tools is the decision for each web tool ("webfetch", "websearch") a
	// WebFetch or WebSearch rule names.
	Tools map[string]string
	// Policy is what the rules leave to judgement.
	Policy Policy
}

// Permissions is the `permissions` object of Claude Code's settings, and of
// the `shell-unwrap.json` the other hosts read: its Read and Edit rules and
// its directories. Its Bash rules are not read.
type Permissions struct {
	Allow                 []string `json:"allow"`
	Ask                   []string `json:"ask"`
	Deny                  []string `json:"deny"`
	AdditionalDirectories []string `json:"additionalDirectories"`
}

// CommandRule is one rule of `shell-unwrap.json`: a program and the words
// that follow it, narrowed by word sequences anywhere after them (Tail) or by
// text anywhere in the command (Text). Exact admits nothing after the
// subcommand. Reason is what a deny tells the agent to do instead.
type CommandRule struct {
	Command    string     `json:"command"`
	Subcommand []string   `json:"subcommand"`
	Tail       [][]string `json:"tail"`
	Text       []string   `json:"text"`
	Exact      bool       `json:"exact"`
	Reason     string     `json:"reason"`
}

// Commands is the `commands` object of `shell-unwrap.json`. Options are the
// options an allow for a program carries over between it and its subcommand;
// an ask or deny matches any options there. SecretNames are denied wherever a
// command names them, and Unmatched "allow" allows what no ask or deny meets.
type Commands struct {
	Allow       []CommandRule       `json:"allow"`
	Ask         []CommandRule       `json:"ask"`
	Deny        []CommandRule       `json:"deny"`
	Options     map[string][]string `json:"options"`
	SecretNames []string            `json:"secret_names"`
	Unmatched   string              `json:"unmatched"`
}

// anyOptions is the hole for any options before a guard's subcommand.
var anyOptions = []string{"-"}

// spellings are the rule as written and, when a word of it starts `~/`, with
// each such word as the absolute path zsh runs it as. A home directory a
// pattern cannot hold as one word gets no second spelling.
func (rule CommandRule) spellings() []CommandRule {
	home, err := os.UserHomeDir()
	if err != nil || strings.ContainsAny(home, " \t*?[") {
		return []CommandRule{rule}
	}
	expanded := false
	absolute := func(words []string) []string {
		found := make([]string, len(words))
		for i, word := range words {
			found[i] = word
			if rest, ok := strings.CutPrefix(word, "~/"); ok {
				found[i], expanded = home+"/"+rest, true
			}
		}
		return found
	}
	twin := rule
	twin.Command = absolute([]string{rule.Command})[0]
	twin.Subcommand = absolute(rule.Subcommand)
	twin.Tail = make([][]string, len(rule.Tail))
	for i, tail := range rule.Tail {
		twin.Tail[i] = absolute(tail)
	}
	if !expanded {
		return []CommandRule{rule}
	}
	return []CommandRule{rule, twin}
}

// patterns are the globs each spelling of a rule stands for behind prefix.
func (rule CommandRule) patterns(options []string, prefix string) []string {
	spellings := rule.spellings()
	found := make([]string, 0, len(spellings))
	for _, spelling := range spellings {
		found = append(found, spelling.globs(options, prefix)...)
	}
	return found
}

// globs are the rule's head, bare and with each of options before the
// subcommand, then each tail right after the head or after other words, then
// each text.
func (rule CommandRule) globs(options []string, prefix string) []string {
	// A `~/` program is also typed `$HOME/`.
	programs := []string{rule.Command}
	if rest, ok := strings.CutPrefix(rule.Command, "~/"); ok {
		programs = append(programs, "$HOME/"+rest)
	}
	subcommand := strings.Join(rule.Subcommand, " ")
	var heads []string
	for _, program := range programs {
		if subcommand == "" {
			heads = append(heads, prefix+program)
			continue
		}
		heads = append(heads, prefix+program+" "+subcommand)
		for _, option := range options {
			heads = append(heads, prefix+program+" "+option+"* "+subcommand)
		}
	}
	if rule.Exact {
		return heads
	}
	stems := heads
	if len(rule.Tail) > 0 {
		stems = nil
		for _, head := range heads {
			for _, tail := range rule.Tail {
				words := strings.Join(tail, " ")
				stems = append(stems, head+" "+words, head+" * "+words)
			}
		}
	}
	var found []string
	for _, stem := range stems {
		if len(rule.Text) == 0 {
			found = append(found, stem+" *")
			// A final ` *` matches the bare command only as the sole wildcard.
			if strings.Contains(stem, "*") {
				found = append(found, stem)
			}
		}
		for _, text := range rule.Text {
			found = append(found, stem+"*"+text+"*")
			if bare, ok := strings.CutSuffix(text, " "); ok {
				found = append(found, stem+"*"+bare)
			}
		}
	}
	return found
}

func head(pattern string) string {
	first, _, _ := strings.Cut(pattern, " ")
	if strings.Contains(first, "*") {
		return ""
	}
	return first
}

func (b bucket) add(pattern, reason string) {
	key := head(pattern)
	b[key] = append(b[key], Rule{Pattern: pattern, Reason: reason})
}

// guards indexes ask or deny rules. Each also stands behind every policy
// wrapper the peel does not see through, right before the command and with
// the wrapper's arguments between.
func guards(rules []CommandRule, policy Policy) bucket {
	prefixes := []string{""}
	for wrapper := range policy.Wrappers {
		if !slices.Contains(Wrappers(), wrapper) {
			prefixes = append(prefixes, wrapper+" ", wrapper+" * ")
		}
	}
	slices.Sort(prefixes)
	found := bucket{}
	for _, rule := range rules {
		for _, prefix := range prefixes {
			for _, pattern := range rule.patterns(anyOptions, prefix) {
				found.add(pattern, rule.Reason)
			}
		}
	}
	return found
}

// BuildRules indexes the command rules, and a permissions object's path
// rules and directories.
func BuildRules(permissions Permissions, commands Commands, policy Policy) Rules {
	directories := make([]string, 0, len(permissions.AdditionalDirectories))
	for _, directory := range permissions.AdditionalDirectories {
		directories = append(directories, realPath(directory))
	}
	allow := bucket{}
	if commands.Unmatched == "allow" {
		allow.add("*", "")
	} else {
		for _, rule := range commands.Allow {
			for _, pattern := range rule.patterns(commands.Options[rule.Command], "") {
				allow.add(pattern, "")
			}
		}
	}
	deny := guards(commands.Deny, policy)
	secretNames := make([]*regexp.Regexp, 0, len(commands.SecretNames))
	for _, name := range commands.SecretNames {
		secretNames = append(secretNames, regexp.MustCompile(`(?:^|[^A-Za-z0-9_])`+regexp.QuoteMeta(name)+`(?:$|[^A-Za-z0-9_])`))
	}
	// The strictest effect that names a web tool decides it.
	tools := map[string]string{}
	for _, listed := range []struct {
		effect  string
		entries []string
	}{{"allow", permissions.Allow}, {"ask", permissions.Ask}, {"deny", permissions.Deny}} {
		for name, entry := range map[string]string{"webfetch": "WebFetch(*)", "websearch": "WebSearch(*)"} {
			if slices.Contains(listed.entries, entry) {
				tools[name] = listed.effect
			}
		}
	}
	paths := append(pathRules("allow", permissions.Allow), pathRules("ask", permissions.Ask)...)
	return Rules{
		Tools:       tools,
		Allow:       allow,
		Ask:         guards(commands.Ask, policy),
		Deny:        deny,
		SecretNames: secretNames,
		Directories: directories,
		Paths:       append(paths, pathRules("deny", permissions.Deny)...),
		Policy:      policy,
	}
}

// LoadRules reads the `permissions` of a settings file, which anchors its
// path rules, and the `commands` and `policy` of a shell-unwrap.json. Both
// must be readable: without the commands every deny would be dropped.
func LoadRules(settings, policy string) (Rules, error) {
	var paths struct {
		Permissions Permissions `json:"permissions"`
	}
	var commands struct {
		Commands Commands `json:"commands"`
		Policy   Policy   `json:"policy"`
	}
	for _, file := range []struct {
		path string
		into any
	}{{settings, &paths}, {policy, &commands}} {
		data, err := os.ReadFile(file.path)
		if err != nil {
			return Rules{}, err
		}
		if err := json.Unmarshal(data, file.into); err != nil {
			return Rules{}, err
		}
	}
	rules := BuildRules(paths.Permissions, commands.Commands, commands.Policy)
	rules.Root = filepath.Dir(settings)
	return rules, nil
}

// matching is the rules in b whose glob matches text.
func (b bucket) matching(text string) []Rule {
	word, _, _ := strings.Cut(text, " ")
	var found []Rule
	for _, rule := range append(append([]Rule{}, b[word]...), b[""]...) {
		if Glob(rule.Pattern).MatchString(text) {
			found = append(found, rule)
		}
	}
	return found
}

// candidates are the rules a template may meet: its program's, those without
// one, or all when the program is decided at run time.
func (b bucket) candidates(template string) []Rule {
	program, _, _ := strings.Cut(template, " ")
	if strings.ContainsAny(program, wilds) {
		var all []Rule
		for _, rules := range b {
			all = append(all, rules...)
		}
		return all
	}
	return append(append([]Rule{}, b[program]...), b[""]...)
}

// Denial is the message for a denied command.
func Denial(command, reason string) string {
	message := "`" + command + "` is denied by the shell rules"
	if reason != "" {
		message += ": " + reason
	}
	return message
}

// spelled is each spelling of a command's words as the text a rule reads.
func spelled(words []string) []string {
	spellings := append([][]string{words}, Spellings(words)...)
	texts := make([]string, 0, len(spellings))
	for _, spelling := range spellings {
		texts = append(texts, strings.Join(spelling, " "))
	}
	return texts
}

// matchesSecret is whether text names any configured secret variable on an
// identifier boundary (so `GITHUB_TOKEN_SECRET_NAME` does not match
// `GITHUB_TOKEN`, while `$GITHUB_TOKEN` and `printenv GITHUB_TOKEN` do).
func (r Rules) matchesSecret(text string) bool {
	for _, pattern := range r.SecretNames {
		if pattern.MatchString(text) {
			return true
		}
	}
	return false
}

// Denied is the denial for the first of a command's spellings a deny rule
// matches, or "".
func (r Rules) Denied(words []string) string {
	for _, sp := range append([][]string{words}, Spellings(words)...) {
		raw := strings.Join(sp, " ")
		if r.matchesSecret(raw) {
			return Denial(raw, "")
		}
		cleaned := stripBqQueryStrings(sp)
		text := strings.Join(cleaned, " ")
		sel, hasSel := selected(sp)
		headText := ""
		if hasSel && sel.Settings {
			headText = strings.Join(sp[:sel.From], " ")
		}
		word, _, _ := strings.Cut(text, " ")
		var found []Rule
		for _, rule := range append(append([]Rule{}, r.Deny[word]...), r.Deny[""]...) {
			target := text
			if hasSel && sel.Settings && textRule(rule.Pattern) {
				target = headText
			}
			if Glob(rule.Pattern).MatchString(target) {
				found = append(found, rule)
			}
		}
		if len(found) == 0 {
			continue
		}
		for _, rule := range found {
			if rule.Reason != "" {
				return Denial(raw, rule.Reason)
			}
		}
		return Denial(raw, "")
	}
	return ""
}

// Asked is the first of a command's spellings an ask rule matches, or "".
func (r Rules) Asked(words []string) string {
	for _, spelling := range spelled(words) {
		if len(r.Ask.matching(spelling)) > 0 {
			return spelling
		}
	}
	return ""
}

// real is a path with `~` expanded and symlinks resolved as far as it exists.
func realPath(path string) string {
	home, _ := os.UserHomeDir()
	if path == "~" || strings.HasPrefix(path, "~/") {
		path = home + path[1:]
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	return resolve(absolute)
}

// maxLinks is how many symlinks resolve follows, as the kernel stops at 40.
const maxLinks = 40

// resolve follows every symlink in an absolute path, component by
// component, including one whose target does not exist yet: writing through
// it creates the target. Components past the first that does not exist stay
// as written.
func resolve(absolute string) string {
	pending := strings.Split(strings.TrimPrefix(absolute, "/"), "/")
	done := "/"
	for hops := 0; len(pending) > 0; {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			done = filepath.Dir(done)
			continue
		}
		next := filepath.Join(done, part)
		info, err := os.Lstat(next)
		if err != nil {
			return filepath.Join(append([]string{next}, pending...)...)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			done = next
			continue
		}
		hops++
		target, err := os.Readlink(next)
		if err != nil || hops > maxLinks {
			return filepath.Join(append([]string{next}, pending...)...)
		}
		if filepath.IsAbs(target) {
			done = "/"
		}
		pending = append(strings.Split(strings.TrimPrefix(target, "/"), "/"), pending...)
	}
	return done
}

func inside(target string, directories []string) bool {
	for _, root := range directories {
		prefix := root
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		if target == root || strings.HasPrefix(target, prefix) {
			return true
		}
	}
	return false
}
