# shell-unwrap

Applies your shell permission rules to wrapped commands, as Antigravity, Claude
Code and Codex hooks, an OpenCode 2 plugin, and a Pi extension that share one
peel. The hooks are one Go binary, `dist/hook/shell-unwrap`, which takes its
host as the first argument: `antigravity`, `claude` or `codex`. The OpenCode
plugin and the Pi extension run inside their hosts, so they stay TypeScript and
ask the same binary through `shell-unwrap judge`.

OpenCode matches a `shell` rule against a command's raw text, so a deny for
`rm *` does not catch `timeout 30 rm -rf x`, `FOO=1 rm -rf x`, or
`/bin/rm -rf x`. The usual workaround is a copy of every deny behind every
wrapper, which multiplies a ruleset many times over. Claude Code peels some
wrappers itself and its denies catch most peeled spellings, but a loop, a
subshell, a command substitution, `xargs -n1`, or `env -u` prompts even when
every program in it is allowed, and it never shows the model why a deny exists.

## How it works

shell-unwrap applies rules; it holds none. It reads three inputs:

- the command rules in a `shell-unwrap.json`, in Claude Code's config root or
  beside the other hosts' binary (see [Rules](#rules));
- the path rules: the Read and Edit rules and `additionalDirectories` of
  Claude Code's `permissions`, in its `settings.json` or, for the other hosts,
  in that `shell-unwrap.json`;
- the policy in that `shell-unwrap.json`: the wrappers an allow carries through,
  each with the options that keep it the same command (`*` for every option
  its grammar reads), the assignments that change nothing a rule decides
  (`NAME=value`, or `NAME` for any plain value, which `export` may also set),
  the shell options a script may set with `setopt` or `set`, and `restructure`
  and `prompts` (below);
- the grammar in `internal/unwrap/programs.yaml`: facts about how programs read
  their arguments, which options take values, where a wrapper's command starts,
  where `--` ends the options, and what an argument does (a directory, a
  setting, a script it runs, a file it reads or writes, an option that acts by
  itself).

Every entry point peels launch prefixes from a command, repeatedly, and judges
each peeled spelling by the rules. It peels leading `NAME=value` assignments, a
program path (`/bin/rm` is judged as `rm`), and every wrapper the grammar
lists, with the options each takes. Words come from mvdan/sh with their quoting
removed, so `\rm` and `"rm"` are `rm`.

The innermost command is also judged with its flags read apart: a bundle of up
to four short flags split (`-fu` as `-f -u`), a joined value detached
(`--method=POST`, `-chdir=dir`, `-n1`, `-XPOST`), and a short bundle whose
tail could be a value read both ways (`-oL` as `-o -L` and `-o L`), so a rule
written for `-f` or `--method POST` needs no copy for each spelling. A longer
run of letters is a single-dash long option (`-extra`) and stays whole.

When the rules deny a peeled spelling, the command is denied, and when a rule
asks for one, an allowed command asks. The one allow it carries goes the other
way: a command that would otherwise ask is allowed when peeling only the
policy's wrappers, with their listed literal options, and its assignments
reaches an allow rule, so `timeout 30 git status` runs wherever `git status`
does. A wrapper is named bare or from `/bin` or `/usr/bin`. `xargs` appends
its input, or puts it in place of its replacement string (`-I`, `-J`), so the
command must pass with that input in place: an exact rule never carries it,
and a guard judges it. A wrapper whose grammar runs scripts (`hyperfine`) is
judged by every script it runs, each analysed as a command from where it runs,
when no rule of its own decides it. The guards read each command inside such a
script too, so `hyperfine 'rm -rf x'` meets a deny for `rm *`. A profiler that
launches a command (`samply record`, `py-spy record -- …`, `leaks -atExit -- …`)
is a wrapper like any other; one that reads its own options among the command's
words carries an allow only to the words after a `--`. A narrower rule matching
any spelling on the way decides instead, so an ask written for `timeout * bq cp`
still asks. Other assignments, program paths, and wrappers outside the policy
never carry an allow: they change the program, its user, or its environment, and
`./gradlew` must not inherit anything from `gradlew`.

Through every layer, what the arguments do is judged too: a file an argument
reads or writes (`tee out.txt`, `hyperfine --export-json f`) must pass the
Read and Edit rules as a redirect does, and an option that acts by itself
(`find -exec`, `fd -x`) leaves the command to Claude, as does an option a
program's grammar declines (attaching to a process) or, for a grammar that
lists every option, one it does not list, even when a rule allows the
command. A launcher whose rules
name its command with it (`uv run`, as `uv run * python - *`) is not peeled.

It does not interpret `sh -c` or `eval` payloads. Options between a program
and its subcommand are the rules' to cover: an ask or deny matches any of them
(`prog -* sub`), and an allow only those its `options` list.

### Whole-policy hosts

Antigravity, OpenCode and Pi get no shell rules from the compiler, so
shell-unwrap is their whole command policy. They read the `shell-unwrap.json`
beside the binary: the command rules, the policy, and Claude's `permissions`
object for its path rules. A command the rules leave undecided asks.

`shell-unwrap judge` is the entry point of the OpenCode plugin and the Pi
extension. It reads `{"commands": [...], "cwd": "..."}` on stdin and prints
`{"decision": "allow"|"ask"|"deny", "reason": "..."}`. Of several commands, the
strictest decides: a deny before an ask before an allow, with the reason of the
first command that has that decision. An error leaves the caller to fail
closed.

#### Antigravity

The hook is a `PreToolUse` command in `~/.gemini/config/hooks.json`, and the
binary sits beside it. It judges a `run_command` call by the command rules
and answers `allow`, `ask` or `deny` in Antigravity's own spelling.

It judges a file tool's call by the Read and Edit rules, globs included, which
Antigravity's own file rules cannot hold. The tools and the argument that
names the path are the CLI's `read_file`, `write_file` and `edit_file`
(`Path`), and the App's `view_file` (`AbsolutePath`), `list_dir`
(`DirectoryPath`), `find_by_name` (`SearchDirectory`), `grep_search`
(`SearchPath`), and `write_to_file`, `replace_file_content` and
`multi_replace_file_content` (`TargetFile`). A relative path is read from the
event's `cwd`. An allow is `auto_approve`, which still yields to the user's
own deny and ask rules; an ask rule is `force_ask`; a path no rule decides is
`ask`, which an "always allow" grant still passes.

It judges a `search_web` call by the `WebSearch(*)` rule, because Antigravity
has no permission action for web search: a deny blocks and an ask is
`force_ask`.

Any other tool, and a file tool that names no path, gets `allow`, which defers
to Antigravity's own rules. An error blocks the call, so its guards fail
closed.

#### OpenCode

The plugin hooks `permission.evaluate`. `opencode.json` holds one shell rule,
`shell * ask`, and the plugin answers every shell evaluation with the binary's
decision for the commands OpenCode found: allow, ask, or deny with the rule's
reason. The binary sits one directory above the plugin. OpenCode's own deny,
such as an agent that denies shell, never reaches the plugin and stands. Any
other native shell rule of an agent or session is replaced by the binary's
decision. The plugin denies the command when the binary cannot run. With the
policy's `prompts` set to `deny`, a shell command that would still ask is
denied instead, naming what needs approval.

`opencode.json` also holds `read * ask` and `edit * ask`, and the plugin
answers every `read`, `edit` and `external_directory` evaluation with the
decision of the path rules for its files. OpenCode names a file inside the
session directory by its relative path, which the plugin resolves against
that directory, and an external directory as `<directory>/*`, which the plugin
reads as a file in it. An allow or a deny decides the evaluation. An ask
leaves OpenCode's own effect, so a later rule of an agent or session, or an
approval the user saved, still allows what the path rules do not decide. A
path on another machine (`name:/path`) and the `*` OpenCode asks for a command
it cannot analyze are not judged. The plugin denies the file action when the
binary cannot run.

### Claude Code

Grok Build runs this hook too. The hook is Claude's whole command policy: the
command rules sit in `shell-unwrap.json` in the Claude root, not as
`Bash(...)` rules in `settings.json`, and the hook answers allow, ask, deny,
or nothing. A command it leaves undecided stays with Claude, which prompts
unless a rule the user granted allows it.

The hook is a `Bash` and `Monitor` PreToolUse command; Monitor runs its
`command` in the Bash tool's shell. It judges every simple command in the
script, including those in loops, pipelines, subshells, and command and
process substitutions, against the command rules, matched as Claude matches a
Bash glob. It denies the whole command when any spelling of one is
denied, asks when any spelling of one is asked, and allows it when every one
provably reaches an allow. Claude skips its own prompts after a hook allow and
evaluates only its deny and ask rules, so an allow must never be wrong. It
asks when it cannot parse the command, cannot read `settings.json` or
`shell-unwrap.json`, or fails, so its guards fail closed. Claude's bypass
permissions mode still shows a hook's ask, so in that mode the hook never
asks; its denies still apply.

Some commands it leaves to Claude only because of how they are written: a
program named at run time, `git -C` or `cd` to a run-time directory, a
redirect to a run-time path, or a run-time value that an allow rule covers for
some values but not all. With `restructure` set to `deny` or `ask` in the
policy, it denies or asks for such a command with how to rewrite it (`git -C
~/repo status`, `for f in a.txt b.txt`). It does so only when every step it
leaves undecided is of that kind: a program no allow rule covers, or a guard a
run-time value may meet, still goes to Claude. Bypass mode drops it, as it
drops an ask.

With `prompts` set to `deny`, the hook never leaves a command to a prompt: an
ask, and a command it would leave to Claude, are denied with the reason and a
note that prompts are off, so an unattended agent rewrites the command or
hands it to the user instead of waiting. A command Claude's own rules would
have allowed after the hook abstained is denied too. Bypass mode drops these
denies, as it drops an ask; a hook that cannot read its event or rules still
asks.

The deny and ask guards find commands with mvdan/sh's parser in its zsh and
bash dialects, keeping every command either finds, and judge each piece
between shell operators when neither parses the script. An allow rests on
zsh's reading alone: `internal/unwrap/zsh.go` turns each simple command into
the words zsh passes, with quoting removed and every part zsh decides at run
time (a parameter, a command
substitution, a glob, a brace list, the input `xargs` adds) standing for any
text, including several words or none. What zsh fixes before it runs is
text, not a wildcard: `$HOME`, `$USER`, `$LOGNAME` and `$TMPDIR`, which the
shell inherits from the process that runs the hook and which no allowed command
can reassign, `$PWD` where the `cd`s before it leave it known, a loop variable
over literal words or plain globs (`*/`, `"$PWD"/perf-*`), judged once per
word, or per name the glob matches when the hook runs, when nothing else in
the script sets it, and a literal `$(mktemp)`, `$(mktemp -d)`,
`$(mktemp -t PREFIX)` or `$(mktemp /absolute/templateXXXX)`, read as a name in
`$TMPDIR` or the template's directory with zeros for its random letters, so a
redirect into it is judged by the Edit rules there. Each rule is then graded
against those words. A deny or ask rule that matches every value decides the
command, so `for m in -XPOST; do gh api $m repos/x; done` is denied with the
rule's reason; one that matches only some values, as a guard does for
`git push ${X:---force}` or `echo --force | xargs git push`, leaves it to
Claude, since only run time can tell. A command is allowed only when an allow
rule matches every value and no guard matches any.

Some run-time text cannot reach every part of a rule, and the guards' "may
match" test knows it. A word that cannot split and starts with literal text
other than `-` keeps its run-time part inside that one argument: `src/*`
expands only to names that start `src/`, so `rg -n x src/*.py` cannot meet
`rg * --pre *`. A bare `$f` stays any text, since it may be an option such as
`-XPOST` that a rule matches only once spelled out, except after a literal
`--` in a program that ends its options there (`rg`, `grep`, `fd`, `sed`, `jq`
and the like): `rg -n x -- $f` and `fd -e py | xargs rg -l x --` hold no
option, so only a rule about a path can meet them. The `--` counts only when
no option takes it as its value: the grammar lists the value options of `rg`,
`grep` and `fd`, so `rg -n -- $f` qualifies and `rg -ne -- $f` does not; for
the others, any option just before `--` voids it. When only such words keep a
command from running, and a `--` before them would settle it, the Claude hook
denies it with that advice instead of leaving a prompt; the other hosts' own
rules decide it. Git reads settings only
from `-c` and `--config-env` before its subcommand, from `git config`, and
from a transport URL, so a rule about text inside a word (`git*core.pager*`,
`git -* config*alias.*`) cannot be met by a value after any other literal
built-in subcommand: `git diff $M..HEAD` is allowed, `git -c $x diff` is not.
Git also reads its subcommand once, so a rule for another subcommand
(`git -* credential fill *`) cannot be met by those values either; one for the
same subcommand can, and an alias may stand for any subcommand. `uv run`
starts its literal target with every later word as an argument, so a rule for
another target (`uv run * python - *` after `uv run pytest`) is judged the
same way. A rule
starting with `*` is about the script's text, such as a variable it names,
which no value adds, so it is judged on the text and on every assignment and
`export` in it. Git started in a directory shaped like a bare repository
(HEAD with objects and refs, or a `commondir`) asks, since that directory's
config runs commands; git whose directory is decided at run time stays with
Claude.

A redirect reads or writes a file, and the `Read(...)` and `Edit(...)` rules
judge it as Claude judges its own file tools: `//path` is absolute, `~/path`
is under the home directory, `/path` is beside the settings file, and a bare
path is under the session's working directory. A write needs an Edit allow, a
read a Read allow or a working directory, and a deny or ask decides the
command; a deny or ask is matched ignoring case and, when it names no
directory, at any depth, so it catches every file it could mean. A relative
path is resolved through the `cd`s before it, and a `cd` that may not run, or
runs in a subshell, leaves later relative paths to Claude. A `cd` to a known
directory needs a `cd` allow rule and a target inside the working directories
(the session's and `additionalDirectories`), as Claude itself requires; what
runs there is judged as usual, relative paths against it. Paths are judged as
written and with their symlinks resolved when the hook runs; a file replaced
by a symlink after that is the race every allowed write already has. It leaves
to Claude, by printing nothing, anything whose effect it cannot bound: zsh
parameter flags (`${(e)x}`), indirection, arithmetic, `=cmd` and `~[dir]`
expansion, `print -P` (prompt substitution runs `$(...)`), assignments outside a
command, a loop, `read`, `printf -v` or `print -v` that sets an exported or
zsh-special variable (`path`, `EDITOR`), builtins that change the shell (`eval`,
`trap`, and `setopt` or `export` beyond the policy's shell options and
assignments), redirects to run-time paths, acting options (`find -exec`,
`fd -x`), `cd` to a run-time directory, function definitions,
dynamic program names, and control or Unicode blank characters.

The analysis assumes the zsh Claude Code runs on macOS: EXTENDED_GLOB,
MAGIC_EQUAL_SUBST, KSH_GLOB, BARE_GLOB_QUAL, GLOB_SUBST, IGNORE_BRACES and
RC_QUOTES off; Claude Code's own shell sets the first and fourth.
`test/oracle.test.ts` holds it to that zsh: it hides each denied command
behind every known obfuscation, runs every case in zsh with recording stubs on
`PATH` and recording wrappers around builtins, and fails when an allowed case
runs a program that matches a deny or ask rule or no allow rule, or when no
run of a denied or asked case meets the rule. A glob among a command's
arguments stays a wildcard on purpose: the hook could list the files, but a
background command can create one named `--pre=sh` between the hook's check
and zsh's expansion, and `--` before the glob settles it. A `for` loop's glob
is expanded, so that `git -C "$d"` in a loop over worktrees meets each one's
bare-repository check; a name that starts with `-` keeps the variable any
text, and a file created after the check is the race every judged path has.
`SHELL_UNWRAP_AUDIT=1 bun test test/oracle.test.ts` prints each case's
decision and whether what zsh ran broke the rules, and
`shell-unwrap why SETTINGS CWD` reads JSON-quoted commands, one per line, and
prints each one's decision and, when it is not allowed, the first reason.

### Codex

The hook is a `Bash` `PreToolUse` command in `~/.codex/config.toml`, and the
binary sits in `~/.codex/hooks/` beside a `shell-unwrap.json` that holds the
deny rules. Codex keeps its native rules. Codex prefix rules match a literal
argv prefix and hold no text rule, so the hook judges every command inside a
call with the Claude hook's peel and matching, and denies it when any spelling
of one is denied. It only denies: Codex rejects an `ask` from a `PreToolUse`
hook, so asks stay native `prompt` prefix rules. It denies when it cannot read
its rules or fails, so the guards fail closed, except when the approval policy
is `never` (`permission_mode` `bypassPermissions`). Codex runs a hook only after
the user trusts it in `/hooks`.

### Pi

The extension, `dist/pi/index.js`, sits in
`~/.pi/agent/extensions/shell-unwrap/` beside the binary and its
`shell-unwrap.json`. Pi has no permission system of its own, so the extension
decides every `bash` call and every call of a built-in file tool with
`shell-unwrap judge`: a command by the command rules, and a file by the Read
and Edit rules of the `permissions` object. `read`, `grep`, `find` and `ls`
read the path they name, or the working directory when they name none; `edit`
and `write` write it. An allow runs the call. A deny blocks it with the
reason. An ask prompts the user with "Yes / Yes, for this session / No"; a
session approval covers that exact call. Without a UI an ask blocks. The
extension blocks the call when the binary cannot run. Any other tool is left
to Pi. If the extension fails to load, nothing is gated.

## Rules

Each entry point reads `shell-unwrap.json` from Claude's config root
(`~/.claude/`) or, for the other hosts, from beside the binary:

```json
{
  "commands": {
    "allow": [{"command": "git", "subcommand": ["status"]}],
    "ask": [{"command": "git", "subcommand": ["push"]}],
    "deny": [
      {"command": "rm", "reason": "use `trash`"},
      {"command": "gh", "subcommand": ["api"], "tail": [["-X", "POST"]]},
      {"command": "git", "text": ["core.pager"]}
    ],
    "options": {"git": ["-C", "--no-pager"]},
    "secret_names": ["EXAMPLE_TOKEN"]
  },
  "policy": {"wrappers": {"timeout": ["-k", "-s"]}}
}
```

A rule names a program and the words that follow it. `tail` narrows it to
word sequences right after those or after other words, `text` to literal text
anywhere after them, and `exact` admits nothing after them. An ask or deny
with a subcommand also matches any options before it; an allow only the
program's `options`. A word of the program, subcommand or tail that starts
`~/` names the home directory, however the command spells that path (`~/`,
`$HOME/`, or absolute). An ask or deny
also stands behind each policy wrapper the peel does not see through, right
before the command and with the wrapper's arguments between. `secret_names`
are denied wherever a command names them, and `"unmatched": "allow"` allows
what no ask or deny meets, in place of the allow rules. A deny's `reason`
tells the model what to run instead: when the rule that decided a denied
command has one, the denial names it. A host that cannot read the file fails
as it does on any error.

## Install

coding-agent-sync installs the binary, the OpenCode plugin, and the Pi
extension, with the `shell-unwrap.json` beside the binary, whenever it compiles
permissions; they rely on them. Its permission
audit reads `shell-unwrap spellings`. It builds the binary from a checkout of
this repository and copies the two bundles committed under `dist/opencode/`
and `dist/pi/`, so commit them when `src/` changes. Build everything with:

```sh
bun install
bun run check
```

Standalone, copy `dist/hook/shell-unwrap` into `~/.claude/hooks/` and register
it in `settings.json`. Monitor runs its `command` in the Bash tool's shell, so
the hook judges it as a Bash command:

```json
{"hooks": {"PreToolUse": [{"matcher": "Bash|Monitor", "hooks": [
  {"type": "command", "command": "~/.claude/hooks/shell-unwrap claude"}
]}]}}
```

For OpenCode, copy `dist/opencode/shell-unwrap.js` into
`~/.config/opencode/plugins/`, `dist/hook/shell-unwrap` into
`~/.config/opencode/`, and add `shell * ask`, `read * ask` and `edit * ask`
to its rules.

## Develop

```sh
bun run check
```

`check` typechecks, vets and tests the Go code, builds the binary with Go 1.26
or later and the two TypeScript entry points with Bun, and runs the black-box
tests through the built binary. Every Claude decision case is one row of
`test/decisions.tsv`, judged under `test/policy.json` both in process
(`internal/unwrap/decisions_test.go`) and through the binary
(`test/claude.test.ts`); add a row for each behaviour. A program's arguments are
taught in `internal/unwrap/programs.yaml`, whose header lists the fields. The
rest are the peel's golden tables (`test/spellings.json`,
`test/transparent.json`, from `go test`), the Claude and Codex hooks' decisions,
the OpenCode plugin's and the Pi extension's (`test/judge.test.ts`), and the zsh
oracle, which needs `/bin/zsh`. The parser is mvdan/sh, pinned in `go.mod`. The
plugin typechecks against OpenCode 2.2.6's `@opencode/schema`; `bunfig.toml`
exempts it from the global minimum release age. The live OpenCode test lives in
coding-agent-capabilities (`capabilities/targets/test_opencode_unwrap.py`).
