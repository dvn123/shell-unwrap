package unwrap

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func golden[T any](t *testing.T, name string) map[string]T {
	t.Helper()
	data, err := os.ReadFile("../../test/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var table map[string]T
	if err := json.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	return table
}

// Exact lists: a missing spelling lets a denied command through, and an extra
// one can deny a command that never runs the denied program.
func TestSpellings(t *testing.T) {
	for command, expected := range golden[[]string](t, "spellings.json") {
		if got := append([]string{}, Peeled(command)...); !slices.Equal(got, expected) {
			t.Errorf("Peeled(%q) = %q, want %q", command, got, expected)
		}
	}
}

// The one layer an allow is carried through under test/policy.json's
// policy, or null.
func TestTransparent(t *testing.T) {
	var file struct {
		Policy Policy `json:"policy"`
	}
	data, err := os.ReadFile("../../test/policy.json")
	if err != nil || json.Unmarshal(data, &file) != nil {
		t.Fatal("cannot read test/policy.json")
	}
	for command, expected := range golden[*string](t, "transparent.json") {
		inner, ok := file.Policy.Peel(TextWords(command))
		got := strings.Join(inner, " ")
		switch {
		case expected == nil && ok:
			t.Errorf("Peel(%q) = %q, want none", command, got)
		case expected != nil && (!ok || got != *expected):
			t.Errorf("Peel(%q) = %q, %v, want %q", command, got, ok, *expected)
		}
	}
}

// A rule may match a template when some value of its Wilds makes it match,
// and must match it when every value does.
func TestTemplates(t *testing.T) {
	for _, c := range []struct {
		rule, template string
		may, must      bool
	}{
		{"git push * --force *", "git push " + Wild + " origin", true, false},
		{"git push --force *", "git push origin", false, false},
		{"git *", "git status " + Wild, true, true},
		{"git status *", "git status", true, true},
		{"git status *", "git status " + Wild, true, true},
		{"git status", "git status " + Wild, false, false},
		{"*TOKEN*", "echo " + Wild, true, false},
		{"rm *", "rmdir " + Wild, false, false},
		{"python 'scripts/x.py' *", "python scripts/x.py " + Wild, true, true},
	} {
		if got := MayMatch(c.rule, c.template); got != c.may {
			t.Errorf("MayMatch(%q, %q) = %v, want %v", c.rule, c.template, got, c.may)
		}
		if got := MustMatch(c.rule, c.template); got != c.must {
			t.Errorf("MustMatch(%q, %q) = %v, want %v", c.rule, c.template, got, c.must)
		}
	}
}

// An acting option counts after find's `--`, which ends only -H, -L and -P,
// and as a letter of a bundle of short flags; after fd's `--` it is a pattern.
func TestActingOptions(t *testing.T) {
	for command, acting := range map[string]bool{
		"find -- . -name x -delete": true,
		"find . -exec wc -l {} +":   true,
		"fd -Hx wc -l":              true,
		"fd -ex rs":                 false,
		"fd -- -x":                  false,
		"find . -name x":            false,
	} {
		if got := rolesOf(strings.Fields(command)).acts != ""; got != acting {
			t.Errorf("rolesOf(%q) acts = %v, want %v", command, got, acting)
		}
	}
}
