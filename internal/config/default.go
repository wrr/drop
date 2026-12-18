// Copyright 2025-2026 Jan Wrobel <jan@mixedbit.org>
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

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wrr/drop/internal/osutil"
)

const defaultConfigPerms = 0600

type DefaultMount struct {
	Entry   string
	Comment string
}

func (d DefaultMount) IsHeader() bool {
	return d.Entry == ""
}

func header(comment string) DefaultMount {
	return DefaultMount{
		Entry:   "",
		Comment: comment,
	}
}

// WriteBase writes a default base config file to path.
func WriteBase(path string, homeDir string) error {
	// mounts contains files to expose from home dir, these
	// files are included in the generated default config only if they exist
	// in the user's home.
	mounts := []DefaultMount{
		{"~/.ackrc", ""},
		{"~/.emacs", ""},
		{"~/.profile", ""},
		{"~/.gitconfig", "Remove if you keep secrets in .gitconfig"},
		{"~/.screenrc", ""},
		{"~/.bashrc", "Ensure there are no secrets in your shell config files"},
		{"~/.bash_logout", ""},
		{"~/.bash_profile", ""},
		{"~/.zshenv", ""},
		{"~/.zlogin", ""},
		{"~/.zprofile", ""},
		{"~/.zlogout", ""},
		{"~/.zshrc", ""},
		header("Rename .local/ dirs from host, so the sandbox has its own writable versions"),
		{"~/.local/bin:~/.local-host/bin", ""},
		{"~/.local/include:~/.local-host/include", ""},
		{"~/.local/lib:~/.local-host/lib", ""},
		header("Third-party package managers"),
		{"~/go/bin", "Commands installed by go install"},
		// These need to be mounted in .local, not .local-host, because uv
		// and pipx put absolute path symlinks in .local/bin that point to
		// .local/share/xxx
		//
		// These are also read-only, but env vars below instruct uv and
		// pipx to install packages within the sandbox to
		// .local/share/(uv|pipx)-drop
		{"~/.local/share/uv", "Packages installed by uv"},
		{"~/.local/share/pipx", "Packages installed by pipx"},
		{"~/.local/pipx", "Packages installed by pipx (old location)"},
		{"~/.cargo/bin", "Commands installed by cargo install and rustup"},
		{"~/.cargo/env", "Sourced by shell config files"},
		{"~/.cargo/env.fish", ""},
		{"~/.cargo/env.nu", ""},
		{"~/.cargo/config.toml", "Remove if you keep secrets in cargo config"},
		{"~/.rustup", "Rust toolchains"},
		{"~/.nvm", "Node Version Manager"},
	}

	mounts = keepExistingEntries(mounts, homeDir)

	defaultConfig := fmt.Sprintf(`################################################################
# Drop sandbox base configuration file.
# Environment-specific config files by default extend this file.
################################################################

# Sandboxing runtime:
# "native" - run directly on the host kernel.
# "gvisor" - for added isolation run on the gVisor user-space kernel.
runtime = "native"

# Directories and files exposed to Drop.
#
# Entries can have a compact string syntax, like:
#
# "~/bin" - expose the ~/bin directory as read-only. Directories are
#           exposed with all content, including subdirectories.
# "~/bin:~/bin-host" - expose the ~/bin dir as read-only ~/bin-host.
# "~/plan::rw" - expose the ~/plan file as writable.
# "~/plan:~/plan-host:rw" - expose the ~/plan as writable ~/plan-host.
#
# Alternatively, a verbose dictionary syntax can be used; it allows
# handling paths with ':' characters. Equivalents of the examples
# above with the verbose syntax are:
#
# {source="~/bin"}
# {source="~/bin", target="~/bin-host"}
# {source="~/plan", rw=true}
# {source="~/plan", target="~/plan-host", rw=true}
#
# All paths must be normalized and either start with / or ~/.
#
# Be sure not to expose files with secrets or other sensitive
# data. Configs without sensitive data are safe to expose as read-only.
#
# Use files exposed as read-write carefully and sparingly - untrusted
# programs should not be able to write files that are executed outside
# of the sandbox. Shell config scripts are executed by the host, so
# exposing them as read-write would let sandboxed programs inject
# commands that run outside the sandbox. Read-only is safe.
# Similarly, entries from ~/.bash_history can be executed, so it is
# best not to expose history, but allow shells in Drop environments
# to create isolated history files, one per environment.
mounts = %s

# Paths to dirs or files to block access to.
#
# Host filesystem access restrictions still apply in Drop, so you
# don't need to block files your current user already can't access
# (for example /etc/shadow). Drop also mounts almost
# all dirs read-only, so you don't need to include files just to block
# writing to them.
blocked_paths = [
  # ssh fails if included config files are not owned by root, and files
  # owned by root are seen as owned by nobody in Drop. Blocking this
  # dir makes ssh skip these configs.
  "/etc/ssh/ssh_config.d",
]

[environ]
# Environment variables to expose from the process starting Drop to
# the sandbox. You can use glob patterns to expose all variables with
# a common prefix/suffix.
#
# Do not expose variables containing secrets.
exposed_vars = [
  "XDG_DATA_HOME",
  "XDG_CONFIG_HOME",
  "XDG_STATE_HOME",
  "XDG_DATA_DIRS",
  "XDG_CONFIG_DIRS",
  "XDG_CACHE_HOME",
  "XDG_RUNTIME_DIR",
  "SHELL",
  "LC_*",
  "XTERM_SHELL",
  "EDITOR",
  "PWD",
  "LOGNAME",
  "HOME",
  "LANG",
  "LESSCLOSE",
  "LESSOPEN",
  "LS_COLORS",
  "XTERM_LOCALE",
  "TERM",
  "USER",
  "SHLVL",
  "PATH",
]

# New environment variables passed to the sandboxed process.
# Values can include existing vars as ${VAR_NAME}.
set_vars = [
  "debian_chroot=drop", # Add '(drop)' prefix to shell prompts on Debian-based systems
  "PATH=${PATH}:${HOME}/.local-host/bin", # Add .local/bin from host (mounted as .local-host/bin) to PATH.

  # Config vars for third-party package managers. These are used
  # together with mount rules above to achieve the following:
  # * Sandbox can execute host-installed packages.
  # * Sandbox can install and execute sandbox-only packages.
  # * Sandbox can't install or modify any host-visible packages.

  "GOBIN=${HOME}/.local/bin", # sanbox-only go commands
  "CARGO_INSTALL_ROOT=${HOME}/.local", # cargo commands
  # uv installed packages, Python versions and executables:
  "UV_TOOL_DIR=${HOME}/.local/share/uv-drop/tools",
  "UV_PYTHON_INSTALL_DIR=${HOME}/.local/share/uv-drop/python",
  "UV_TOOL_BIN_DIR=${HOME}/.local/bin",
  "PIPX_HOME=${HOME}/.local/share/pipx-drop", # pipx packages
]

[net]
# Network mode:
# "off"      - programs in the sandbox cannot access remote or local
#              network services. Ports opened by the programs are not
#              accessible from the host.
# "isolated" - programs in the sandbox can access remote services
#              allowed by the firewall. Port mapping settings below
#              determine which services running in the sandbox can be
#              accessed from the host and which services running on
#              the host can be accessed from the sandbox.
mode = "isolated"

# TCP ports published from the sandbox.
#
# Entries have the form: [host_ip/][HOST_PORT:]DROP_PORT
# If host_ip is not specified, it defaults to 127.0.0.1.
# If HOST_PORT is not specified, it defaults to DROP_PORT.
# An empty list means no ports are exposed.
# Example valid list items:
# "8080" - publish port 8080 from the sandbox as 127.0.0.1:8080 on the host
# "8080:8000" - publish port 8000 from the sandbox as 127.0.0.1:8080
#               on the host
# "0.0.0.0/8080:8000" - publish port 8000 from the sandbox as 8080 on
#                       the host, bind it to all the host's IP
#                       addresses. This makes the port externally
#                       accessible if the host has no firewall rules
#                       to block outside traffic to this port
# "127.0.0.1/auto" - all ports open in the sandbox are automatically
#                    published and bound to the host's localhost
#                    address. This is preferable to the plain "auto"
#                    option below when external exposure is not needed,
#                    but requires pasta version 2026_05_07.1afd4ed or
#                    newer.
# "auto" - all ports open in the sandbox are automatically published
#          and bound to ALL the host's IP addresses. This is
#          convenient, but must be used with care; make sure the host
#          has a firewall configured to filter outside traffic.
tcp_published_ports = []
# UDP ports published from the sandbox.
udp_published_ports = []

# Localhost TCP ports open on the host that the sandbox can access.
# Entries have the form
# HOST_PORT[:DROP_PORT]
# If DROP_PORT is not specified, it defaults to HOST_PORT
tcp_host_ports = []
# Localhost UDP ports open on the host that the sandbox can access.
udp_host_ports = []

[net.firewall]
# Firewall for outgoing connections and DNS queries, used when
# net.mode is "isolated".

# Set to false to disable the firewall.
enabled = true

# Log DNS queries and connection attempts to log/firewall.log in the
# environment's directory.
log = true

# Action when no firewall rule matches:
# "ask"   - prompt the user.
# "deny"  - deny the connection or the DNS query.
# "allow" - allow the connection or the DNS query.
default_action = "ask"

# Action used instead of "ask" when the prompt cannot be shown (no
# terminal): "allow" or "deny".
ask_fallback = "deny"

# Files with firewall rules.
# Drop creates preset rule files that can be listed here:
# localnet_ask.rules, localnet_deny.rules and dns_deny.rules.
rule_files = ["localnet_ask.rules", "dns_deny.rules"]

# Inline rules, in the same format as in rule files:
# ACTION DOMAIN | ACTION IP[/PREFIX][:PORTS][/PROTO].
# IPv6 addresses need brackets, like [fd00::1]. Examples:
# "allow example.com"
# "deny 192.0.2.0/24"
# "allow 192.0.2.1:443,8443/tcp"
rules = []

# File where "always allow" and "always deny" decisions are
# saved. Used as a rule file automatically (no need to list it in
# rule_files). If empty or not set, <env-id>.env.rules is used.
saved_rule_file = ""
`, mountEntriesToToml(mounts))

	if err := osutil.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}

	if err := os.WriteFile(path, []byte(defaultConfig), defaultConfigPerms); err != nil {
		return fmt.Errorf("write base config to %v: %v", path, err)
	}

	return nil
}

// WriteDefaultForEnv writes a default config file for a new drop
// environment to path.
//
// The config by default shares the cwd if sharing of cwd does not
// expose the home dir (cwd is homeDir or a parent of it). cwd sharing
// can be disabled by setting noCwd to true.
func WriteDefaultForEnv(path string, noCwd bool, homeDir, cwd string) error {
	mounts := cwdMounts(noCwd, homeDir, cwd)
	mounts = keepExistingEntries(mounts, homeDir)
	envConfig := fmt.Sprintf(`#######################################################
# Drop sandbox environment-specific configuration file.
#######################################################

# Use all the settings from the base.toml file. List settings set in
# this file are appended to the lists from base.toml. Single-value
# settings (such as runtime or net.mode) set in this file override the
# values from base.toml.
extends = "./base.toml"

# Add any settings that apply to this environment only:

mounts = %s

blocked_paths = []

[environ]
exposed_vars = []
set_vars = []

[net]
# Uncomment to disable network access for this environment:
# mode = "off"

tcp_published_ports = []
udp_published_ports = []
tcp_host_ports = []
udp_host_ports = []

[net.firewall]
# Uncomment to disable the firewall for this environment:
# enabled = false

# Uncomment to block all traffic not allowed by the rules:
# default_action = "deny"

rule_files = []
rules = []
`, mountEntriesToToml(mounts))

	if err := osutil.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}

	if err := os.WriteFile(path, []byte(envConfig), defaultConfigPerms); err != nil {
		return fmt.Errorf("write environment config to %v: %v", path, err)
	}

	return nil
}

func cwdMounts(noCwd bool, homeDir, cwd string) []DefaultMount {
	// Add cwd to configured mounts, but only if cwd is not the home
	// directory or a parent of it to avoid exposing the whole home
	// directory.
	if !noCwd && !osutil.IsSubDirOrSame(cwd, homeDir) {
		// If cwd is under home dir, add a config entry that uses '~' to
		// represent home, not the absolute home dir path.
		cwdCleaned := osutil.HomeDirToTilde(cwd, homeDir)
		return []DefaultMount{
			{Entry: cwdCleaned + "::rw", Comment: "Allow read-write"},
			{Entry: cwdCleaned + "/.git", Comment: "Allow read-only, block changing git config or adding hooks"},
		}
	}
	return nil
}

func keepExistingEntries(entries []DefaultMount, homeDir string) []DefaultMount {
	var existing []DefaultMount
	for _, e := range entries {
		keep := false
		if e.IsHeader() {
			keep = true
		} else {
			src := strings.SplitN(e.Entry, ":", 2)[0]
			path := osutil.TildeToHomeDir(src, homeDir)
			if osutil.CanStat(path) {
				keep = true
			}
		}
		if keep {
			existing = append(existing, e)
		}
	}
	return existing
}

func mountEntriesToToml(entries []DefaultMount) string {
	lines := []string{"["}
	hdr := ""
	for _, e := range entries {
		if e.IsHeader() {
			// Keep the header to output it later if there is at least one
			// non-filtered entry to which the header should apply.
			hdr = fmt.Sprintf("  # %s", e.Comment)
		} else {
			if hdr != "" {
				if len(lines) != 1 {
					// Add a new line before the header except if it is placed
					// just after the list opening.
					lines = append(lines, "")
				}
				lines = append(lines, hdr)
				hdr = ""
			}
			if e.Comment != "" {
				lines = append(lines, fmt.Sprintf("  %q, # %s", e.Entry, e.Comment))
			} else {
				lines = append(lines, fmt.Sprintf("  %q,", e.Entry))
			}
		}
	}
	if len(lines) == 1 {
		return "[]"
	}

	lines = append(lines, "]")
	return strings.Join(lines, "\n")
}
