// Copyright 2026 Jan Wrobel <jan@mixedbit.org>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package firewall

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrr/drop/internal/config"
)

func addTestRules(t *testing.T, rs *RuleSet, lines []string) {
	for _, line := range lines {
		r, err := parseRule(line)
		if err != nil {
			t.Fatalf("parseRule(%q): %v", line, err)
		}
		rs.Add(r)
	}
}

func newTestRuleSet(t *testing.T, defaultAction Action, lines []string) *RuleSet {
	t.Helper()
	rs := newEmptyRuleSet(defaultAction)
	addTestRules(t, rs, lines)
	return rs
}

func TestNewRuleSet(t *testing.T) {
	cases := []struct {
		defaultAction string
		rules         []string
		wantDefault   Action
		want          Action
	}{
		{"allow", nil, Allow, Allow},
		{"deny", nil, Deny, Deny},
		{"ask", nil, Ask, Ask},
		{"deny", []string{"allow example.com"}, Deny, Allow},
		{"allow", []string{"deny example.com"}, Allow, Deny},
		// Rules are added in the config order.
		{"ask", []string{"allow example.com", "deny example.com"}, Ask, Deny},
		{"ask", []string{"deny example.com", "allow example.com"}, Ask, Allow},
	}
	for _, c := range cases {
		cfg := &config.Firewall{DefaultAction: c.defaultAction, Rules: c.rules}
		rs, err := NewRuleSet(cfg, "")
		if err != nil {
			t.Fatalf("NewRuleSet(%+v): %v", cfg, err)
		}
		if rs.defaultAction != c.wantDefault {
			t.Errorf("NewRuleSet(%+v): default action %v, want %v", cfg, rs.defaultAction, c.wantDefault)
		}
		if got := rs.ResolverAction("example.com"); got != c.want {
			t.Errorf("NewRuleSet(%+v): ResolverAction(example.com) = %v, want %v", cfg, got, c.want)
		}
	}
}

func TestNewRuleSetAddressRule(t *testing.T) {
	cfg := &config.Firewall{
		DefaultAction: "allow",
		Rules:         []string{"deny 1.2.3.4"},
	}
	rs, err := NewRuleSet(cfg, "")
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}
	addr := netip.MustParseAddr("1.2.3.4")
	if got := rs.connectionAction(destination{addr: addr, port: 443, proto: "tcp"}); got != Deny {
		t.Errorf("connectionAction(%s) = %v, want %v", addr, got, Deny)
	}
}

func TestNewRuleSetErrors(t *testing.T) {
	cases := []struct {
		cfg     config.Firewall
		wantErr string
	}{
		{config.Firewall{DefaultAction: "maybe"}, `invalid action "maybe"`},
		{config.Firewall{DefaultAction: "ask", Rules: []string{"allow example.com", "allow example.com:0"}},
			`firewall rule "allow example.com:0": invalid port "0"`},
	}
	for _, c := range cases {
		_, err := NewRuleSet(&c.cfg, "")
		if err == nil {
			t.Errorf("NewRuleSet(%+v): expected an error", c.cfg)
		} else if !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("NewRuleSet(%+v): error %q, want %q", c.cfg, err, c.wantErr)
		}
	}
}

func writeRuleFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewRuleSetRuleFiles(t *testing.T) {
	first := writeRuleFile(t, "first.rules", `# Comment

  allow a.com
deny b.com
   # Indented comment
allow c.com
allow d.com`)
	second := writeRuleFile(t, "second.rules", "deny c.com\n")
	saved := writeRuleFile(t, "saved.rules", "allow e.com\n")
	cfg := &config.Firewall{
		DefaultAction: "ask",
		RuleFiles:     []string{first, second},
		SavedRuleFile: saved,
		Rules:         []string{"deny d.com", "deny e.com"},
	}
	rs, err := NewRuleSet(cfg, "")
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}
	cases := []struct {
		domain string
		want   Action
	}{
		{"a.com", Allow},
		{"b.com", Deny},
		// A later file overrides an earlier one.
		{"c.com", Deny},
		// Inline rules override files.
		{"d.com", Deny},
		// Saved rules override inline rules.
		{"e.com", Allow},
		{"f.com", Ask},
	}
	for _, c := range cases {
		if got := rs.ResolverAction(c.domain); got != c.want {
			t.Errorf("ResolverAction(%s) = %v, want %v", c.domain, got, c.want)
		}
	}
}

func TestNewRuleSetRuleFileErrors(t *testing.T) {
	invalid := writeRuleFile(t, "invalid.rules", `# Comment
allow a.com
alow b.com
`)
	invalidErr := invalid + `:3: firewall rule "alow b.com"`
	expectNewRuleSetErr(t, &config.Firewall{
		DefaultAction: "ask",
		RuleFiles:     []string{invalid},
	}, invalidErr)
	missing := filepath.Join(t.TempDir(), "missing.rules")
	missingErr := "firewall rule file: open " + missing + ": no such file or directory"
	expectNewRuleSetErr(t, &config.Firewall{
		DefaultAction: "ask",
		RuleFiles:     []string{missing},
	}, missingErr)
	expectNewRuleSetErr(t, &config.Firewall{
		DefaultAction: "ask",
		SavedRuleFile: invalid,
	}, invalidErr)
	uncreatable := filepath.Join(t.TempDir(), "missing-dir", "saved.rules")
	expectNewRuleSetErr(t, &config.Firewall{
		DefaultAction: "ask",
		SavedRuleFile: uncreatable,
	}, "saved rule file "+uncreatable+" cannot be created")
}

func expectNewRuleSetErr(t *testing.T, cfg *config.Firewall, wantErr string) {
	t.Helper()
	_, err := NewRuleSet(cfg, "")
	if err == nil {
		t.Errorf("NewRuleSet(%+v): expected an error", cfg)
	} else if !strings.Contains(err.Error(), wantErr) {
		t.Errorf("NewRuleSet(%+v): error %q, want %q", cfg, err, wantErr)
	}
}

func TestNewRuleSetMissingSavedRuleFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "saved.rules")
	cfg := &config.Firewall{DefaultAction: "ask", SavedRuleFile: missing}
	if _, err := NewRuleSet(cfg, ""); err != nil {
		t.Errorf("NewRuleSet: %v", err)
	}
}

func TestSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "saved.rules")
	// Not used, because SavedRuleFile is set.
	defaultFile := filepath.Join(dir, "default.rules")
	cfg := &config.Firewall{DefaultAction: "ask", SavedRuleFile: path}
	rs, err := NewRuleSet(cfg, defaultFile)
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}
	toSave := []Rule{
		{action: Allow, domain: "a.com"},
		{action: Deny, addr: netip.MustParsePrefix("fd00::1/128")},
	}
	for _, r := range toSave {
		if err := rs.Save(r); err != nil {
			t.Fatalf("Save(%s): %v", r, err)
		}
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "allow a.com\ndeny [fd00::1]\n"
	if string(content) != want {
		t.Errorf("saved rule file = %q, want %q", content, want)
	}
	if _, err := os.Stat(defaultFile); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("default rule file %s created", defaultFile)
	}
	// Save does not add rules to the set.
	if got := rs.ResolverAction("a.com"); got != Ask {
		t.Errorf("ResolverAction(a.com) = %v, want %v", got, Ask)
	}

	// Saved rules are loaded on the next start.
	rs, err = NewRuleSet(cfg, "")
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}
	if got := rs.ResolverAction("a.com"); got != Allow {
		t.Errorf("ResolverAction(a.com) after reload = %v, want %v", got, Allow)
	}
}

func TestSaveToDefaultFile(t *testing.T) {
	defaultFile := writeRuleFile(t, "default.rules", "allow a.com\n")
	cfg := &config.Firewall{DefaultAction: "ask"}
	rs, err := NewRuleSet(cfg, defaultFile)
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}
	if got := rs.ResolverAction("a.com"); got != Allow {
		t.Errorf("ResolverAction(a.com) = %v, want %v", got, Allow)
	}
	if err := rs.Save(Rule{action: Deny, domain: "b.com"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	content, err := os.ReadFile(defaultFile)
	if err != nil {
		t.Fatal(err)
	}
	want := "allow a.com\ndeny b.com\n"
	if string(content) != want {
		t.Errorf("default rule file = %q, want %q", content, want)
	}
}

func TestSaveWithoutSavedRuleFile(t *testing.T) {
	rs, err := NewRuleSet(&config.Firewall{DefaultAction: "ask"}, "")
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}
	if err := rs.Save(Rule{action: Allow, domain: "a.com"}); err == nil {
		t.Error("Save: expected an error")
	}
}

func TestResolverAction(t *testing.T) {
	cases := []struct {
		rules []string
		want  Action
	}{
		{nil, Ask},
		{[]string{"allow other.com"}, Ask},
		{[]string{"allow example.com", "deny example.com"}, Deny},
		{[]string{"deny example.com", "allow example.com"}, Allow},
		{[]string{"ask example.com", "deny example.com", "allow example.com"}, Allow},
		// Address rules don't affect DNS queries.
		{[]string{"deny example.com", "allow 1.2.3.4"}, Deny},
	}
	for _, c := range cases {
		rs := newTestRuleSet(t, Ask, c.rules)
		if got := rs.ResolverAction("example.com"); got != c.want {
			t.Errorf("rules %q: ResolverAction(example.com) = %v, want %v", c.rules, got, c.want)
		}
	}
}

func TestConnectionAction(t *testing.T) {
	cases := []struct {
		rules  []string
		domain string
		addr   string
		port   int
		want   Action
	}{
		{nil, "example.com", "1.2.3.4", 443, Ask},
		{[]string{"allow example.com"}, "other.com", "1.2.3.4", 443, Ask},
		{[]string{"allow example.com"}, "example.com", "1.2.3.4", 443, Allow},
		// Address rules win over domain rules.
		{[]string{"deny 1.2.3.4", "allow example.com"}, "example.com", "1.2.3.4", 443, Deny},
		{[]string{"ask 1.0.0.0/8", "allow example.com"}, "example.com", "1.2.3.4", 443, Ask},
		// Domain rules apply to all ports not matched by address rules.
		{[]string{"allow example.com"}, "example.com", "1.2.3.4", 22, Allow},
		{[]string{"deny example.com", "allow 1.2.3.4:443"}, "example.com", "1.2.3.4", 443, Allow},
		{[]string{"deny example.com", "allow 1.2.3.4:443"}, "example.com", "1.2.3.4", 80, Deny},
		{[]string{"allow example.com", "deny 1.2.3.4/tcp"}, "example.com", "1.2.3.4", 443, Deny},
		// The last matching rule wins.
		{[]string{"allow 1.2.3.4", "deny 1.0.0.0/8:443"}, "", "1.2.3.4", 443, Deny},
		{[]string{"deny 1.0.0.0/8:443", "allow 1.2.3.4"}, "", "1.2.3.4", 443, Allow},
		{[]string{"allow 1.2.0.0/16", "deny 1.0.0.0/8"}, "", "1.2.3.4", 443, Deny},
		{[]string{"deny 1.0.0.0/8", "allow 1.2.0.0/16"}, "", "1.2.3.4", 443, Allow},
		{[]string{"allow 1.2.3.4:443", "deny 1.2.3.4"}, "", "1.2.3.4", 443, Deny},
		{[]string{"deny 1.2.3.4", "allow 1.2.3.4:443"}, "", "1.2.3.4", 443, Allow},
		{[]string{"deny 1.2.3.4", "allow 1.2.3.4:443"}, "", "1.2.3.4", 80, Deny},
		{[]string{"allow 1.2.3.4/tcp", "deny 1.2.3.4"}, "", "1.2.3.4", 443, Deny},
		// Later rules that don't match are skipped.
		{[]string{"allow 1.2.3.4:443", "deny 1.2.3.4:80"}, "", "1.2.3.4", 443, Allow},
		{[]string{"allow 1.2.3.4/tcp", "deny 1.2.3.4/udp"}, "", "1.2.3.4", 443, Allow},
		{[]string{"allow 1.0.0.0/8", "deny 2.0.0.0/8"}, "", "1.2.3.4", 443, Allow},
		{[]string{"allow 1.2.3.4:80,443", "deny 1.2.3.4:443"}, "", "1.2.3.4", 80, Allow},
		{[]string{"allow 1.2.3.4:80,443", "deny 1.2.3.4:443"}, "", "1.2.3.4", 443, Deny},
		// Of domain rules, the later wins.
		{[]string{"allow example.com", "deny example.com"}, "example.com", "1.2.3.4", 443, Deny},
		// IPv4-mapped addresses are unmapped.
		{[]string{"deny 1.2.3.4"}, "", "::ffff:1.2.3.4", 443, Deny},
	}
	for _, c := range cases {
		rs := newTestRuleSet(t, Ask, c.rules)
		addr := netip.MustParseAddr(c.addr)
		if got := rs.connectionAction(destination{c.domain, addr, c.port, "tcp"}); got != c.want {
			t.Errorf("rules %q: connectionAction(%q, %s, %d) = %v, want %v",
				c.rules, c.domain, addr, c.port, got, c.want)
		}
	}
}
