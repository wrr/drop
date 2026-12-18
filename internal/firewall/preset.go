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
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/wrr/drop/internal/config"
	"github.com/wrr/drop/internal/osutil"
)

const localnetRules = `# Filters connections to the local network.
#
# Mitigates DNS rebinding. Firewall rules with IP addresses take
# priority over rules with domains, so if an allowed domain returns a
# private IP address, the address is still matched by the rules below.
#
# IPv6 addresses are often public, so can't be matched by generic
# rules. To cover them, add a rule with your network's prefix (see 'ip
# -6 addr'), for example: %[1]s [2001:db8:1234::/56]

# Private networks.
%[1]s 10.0.0.0/8
%[1]s 172.16.0.0/12
%[1]s 192.168.0.0/16
# Carrier-grade NAT, also used by VPNs such as Tailscale.
%[1]s 100.64.0.0/10
# Link-local, includes cloud metadata services (169.254.169.254).
%[1]s 169.254.0.0/16
# Multicast, used by device discovery (mDNS, SSDP).
%[1]s 224.0.0.0/4
# Reserved and broadcast.
%[1]s 240.0.0.0/4

# IPv6 link-local.
%[1]s [fe80::/10]
# IPv6 unique local addresses, the IPv6 private networks.
%[1]s [fc00::/7]
# Deprecated IPv6 site-local.
%[1]s [fec0::/10]
# IPv6 multicast.
%[1]s [ff00::/8]
`

const dnsRules = `# Denies DNS queries that bypass Drop's localhost DNS server.
#
# Drop's DNS server applies the firewall's domain rules.
# Connecting directly to other DNS servers bypasses the rules.
#
# DNS over HTTPS (DoH) uses port 443, so generic address rules can't
# block it without blocking all HTTPS traffic. With the default_action
# "ask", connections to DoH servers (such as dns.google or
# cloudflare-dns.com) are prompted like any other, and can be denied.

# DNS (53), DNS over TLS (853/tcp) and DNS over QUIC (853/udp).
deny 0.0.0.0/0:53,853
deny [::/0]:53,853
`

type preset struct {
	// File name in the config dir.
	name    string
	content string
}

// Presets are ready-made rule files that can be added to rule_files.
var presets = []preset{
	{name: "localnet_deny.rules", content: fmt.Sprintf(localnetRules, "deny")},
	{name: "localnet_ask.rules", content: fmt.Sprintf(localnetRules, "ask")},
	{name: "dns_deny.rules", content: dnsRules},
}

func findPreset(name string) (preset, bool) {
	for _, p := range presets {
		if p.name == name {
			return p, true
		}
	}
	return preset{}, false
}

func isPreset(name string) bool {
	_, ok := findPreset(name)
	return ok
}

func presetExists(configDir, name string) bool {
	return osutil.CanStat(filepath.Join(configDir, name))
}

// createPreset writes the preset rule file name to configDir,
// does nothing if the file already exists.
func createPreset(configDir, name string) error {
	p, ok := findPreset(name)
	if !ok {
		return fmt.Errorf("%s is not a preset rule file", name)
	}
	// Written to a temporary file and then linked, so other Drop
	// processes see either no file or the complete file. Unlike rename,
	// link fails if the file exists.
	path := filepath.Join(configDir, name)
	tmp, err := os.CreateTemp(configDir, name+"-*")
	if err != nil {
		return fmt.Errorf("create firewall rule file %s: %v", path, err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(p.content)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("create firewall rule file %s: %v", path, err)
	}
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create firewall rule file %s: %v", path, err)
	}
	return nil
}

// CreateMissingPresets creates preset rule files listed in
// cfg.RuleFiles that are missing from configDir.
func CreateMissingPresets(cfg *config.Firewall, configDir string) error {
	for _, path := range cfg.RuleFiles {
		dir, name := filepath.Split(path)
		// rule_files paths are absolute after config parsing, only files
		// directly in configDir can be presets.
		if filepath.Clean(dir) != filepath.Clean(configDir) || !isPreset(name) {
			continue
		}
		if presetExists(configDir, name) {
			continue
		}
		if err := createPreset(configDir, name); err != nil {
			return err
		}
	}
	return nil
}

// CreatePresets creates all the preset rule files missing from
// configDir.
func CreatePresets(configDir string) error {
	for _, p := range presets {
		if err := createPreset(configDir, p.name); err != nil {
			return err
		}
	}
	return nil
}
