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
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/wrr/drop/internal/config"
)

func TestLocalnetPresets(t *testing.T) {
	tests := []struct {
		name   string
		action Action
	}{
		{"localnet_deny.rules", Deny},
		{"localnet_ask.rules", Ask},
	}
	const ruleCount = 11
	for _, tc := range tests {
		p, ok := findPreset(tc.name)
		if !ok {
			t.Fatalf("%s: not a preset", tc.name)
		}
		if strings.Contains(p.content, "%!") {
			t.Errorf("%s: bad format verb in content", tc.name)
		}
		path := filepath.Join(t.TempDir(), tc.name)
		if err := os.WriteFile(path, []byte(p.content), 0600); err != nil {
			t.Fatal(err)
		}
		rules := newEmptyRuleSet(Allow)
		if err := addRulesFromFile(path, rules); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		all := rules.prefixRules
		for _, rs := range rules.addrRules {
			all = append(all, rs...)
		}
		for _, r := range all {
			if r.action != tc.action {
				t.Errorf("%s: %s, want action %s", tc.name, r, tc.action)
			}
		}
		if len(rules.domainRules) != 0 {
			t.Errorf("%s: unexpected domain rules", tc.name)
		}
		if len(all) != ruleCount {
			t.Errorf("%s: %d rules, want %d", tc.name, len(all), ruleCount)
		}
	}
}

func TestDNSPreset(t *testing.T) {
	p, ok := findPreset("dns_deny.rules")
	if !ok {
		t.Fatal("not a preset")
	}
	path := filepath.Join(t.TempDir(), p.name)
	if err := os.WriteFile(path, []byte(p.content), 0600); err != nil {
		t.Fatal(err)
	}
	rules := newEmptyRuleSet(Ask)
	if err := addRulesFromFile(path, rules); err != nil {
		t.Fatal(err)
	}
	// IP address rules should take priority over a rule that allows a
	// domain.
	addTestRules(t, rules, []string{"allow dns.google"})
	cases := []struct {
		addr  string
		port  int
		proto string
		want  Action
	}{
		{"8.8.8.8", 53, "udp", Deny},
		{"8.8.8.8", 53, "tcp", Deny},
		{"8.8.8.8", 853, "tcp", Deny},
		{"8.8.8.8", 853, "udp", Deny},
		{"2001:4860:4860::8888", 53, "udp", Deny},
		{"2001:4860:4860::8888", 853, "tcp", Deny},
		{"8.8.8.8", 443, "tcp", Allow},
	}
	for _, c := range cases {
		d := destination{addr: netip.MustParseAddr(c.addr), port: c.port, proto: c.proto, domain: "dns.google"}
		if got := rules.connectionAction(d); got != c.want {
			t.Errorf("%s:%d/%s: %s, want %s", c.addr, c.port, c.proto, got, c.want)
		}
	}
}

// dirFiles returns the names of the files in dir.
func dirFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestCreatePresets(t *testing.T) {
	dir := t.TempDir()
	if err := CreatePresets(dir); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, p := range presets {
		want = append(want, p.name)
		if got := readFile(t, filepath.Join(dir, p.name)); got != p.content {
			t.Errorf("%s content:\n%s\nwant:\n%s", p.name, got, p.content)
		}
	}
	slices.Sort(want)
	// Also ensures no temporary files are left.
	if got := dirFiles(t, dir); !slices.Equal(got, want) {
		t.Errorf("files %v, want %v", got, want)
	}
}

func TestCreatePresetsKeepsExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "localnet_deny.rules")
	const custom = "deny 10.0.0.0/8\n"
	if err := os.WriteFile(path, []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CreatePresets(dir); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, path); got != custom {
		t.Errorf("content %q, want %q", got, custom)
	}
}

func TestCreatePresetsMissingDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	err := CreatePresets(dir)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), dir) {
		t.Errorf("error %q does not name %s", err, dir)
	}
}

func TestCreateMissingPresets(t *testing.T) {
	tests := []struct {
		name string
		// Paths relative to the config dir.
		ruleFiles []string
		// Files expected in the config dir, sorted.
		want []string
	}{
		{
			name:      "listed preset",
			ruleFiles: []string{"localnet_deny.rules"},
			want:      []string{"localnet_deny.rules"},
		},
		{
			name:      "all presets",
			ruleFiles: []string{"localnet_deny.rules", "localnet_ask.rules"},
			want:      []string{"localnet_ask.rules", "localnet_deny.rules"},
		},
		{
			name:      "preset name in other dir",
			ruleFiles: []string{"../other/localnet_deny.rules"},
			want:      nil,
		},
		{
			name:      "not a preset",
			ruleFiles: []string{"custom.rules"},
			want:      nil,
		},
		{
			name:      "path not clean",
			ruleFiles: []string{"./localnet_ask.rules"},
			want:      []string{"localnet_ask.rules"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "config")
			otherDir := filepath.Join(root, "other")
			for _, d := range []string{dir, otherDir} {
				if err := os.Mkdir(d, 0700); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &config.Firewall{}
			for _, f := range tc.ruleFiles {
				// Not cleaned, to check CreateMissingPresets doesn't rely on
				// clean paths.
				cfg.RuleFiles = append(cfg.RuleFiles, dir+"/"+f)
			}
			if err := CreateMissingPresets(cfg, dir); err != nil {
				t.Fatal(err)
			}
			if got := dirFiles(t, dir); !slices.Equal(got, tc.want) {
				t.Errorf("files %v, want %v", got, tc.want)
			}
			if got := dirFiles(t, otherDir); len(got) != 0 {
				t.Errorf("files in other dir %v, want none", got)
			}
		})
	}
}

func TestCreateMissingPresetsKeepsExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "localnet_ask.rules")
	const custom = "ask 10.0.0.0/8\n"
	if err := os.WriteFile(path, []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Firewall{RuleFiles: []string{path}}
	if err := CreateMissingPresets(cfg, dir); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, path); got != custom {
		t.Errorf("content %q, want %q", got, custom)
	}
}
