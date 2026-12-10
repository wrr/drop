---
title: Firewall
description: ""
weight: 8
draft: true
---

Many sandboxed workflows need to contact only a handful of external
services. This makes filtering outgoing traffic of a sandbox much more
practical than filtering outgoing traffic of the whole host, where
programs, such as web browsers, connect to a multitude of
destinations.

Filtering with interactive prompts is especially useful because
unexpected outgoing connections can reveal malicious or compromised
code, which often contacts an attacker-controlled server to receive
commands or upload the user's data.

## Configuration

### `[net.firewall]`

Enables the firewall and groups all the firewall settings. The
firewall is not used if `net.mode` is set to `"off"`, because in this
mode mode the sandbox has no network access.

#### `default_action`

An action to take if no rule matches the traffic.

- `default_action = "ask"` (default) - display an interactive prompt to the user
- `default_action = "deny"` - deny a connection or a DNS query
- `default_action = "allow"` - allow a connection or a DNS query

#### `ask_fallback`

An action to take if an interactive prompt cannot be shown to the user
(for example, if a sandbox is run without a terminal
attached). Allowed values are `"deny"` (default) or `"allow"`.

#### `rule_files`

A list of file paths with firewall rules to be loaded. Relative paths
are resolved relative to the location of the config file that sets
them.

#### `saved_rule_file`

A path to a file where interactive prompt 'Always allow' and 'Always
deny' answers are saved as rules. A relative path is resolved relative
to the location of the config file that sets it.

Rules from a `saved_rule_file` are automatically loaded; the file path
doesn't need to be repeated in the `rule_files` list.

If not set, `<env-id>.env.rules` is used. This is also the only rule
file automatically removed by Drop when the Drop environment is
removed.

#### `rules`

A list of inline rules.

#### `log`

`log = false` disables the firewall logging. If log is enabled
(default), all connection attempts and DNS queries sent from the
sandbox via the default sandbox resolver are logged to files located
by default at `~/.local/share/drop/envs/<env-id>/log/firewall.log`.

#### `enabled`

`enabled = false` disables the firewall.

## Interactive prompt

The firewall 'ask' action displays an interactive prompt with the
details of a DNS query or a connection. The user can choose:

- `[a]llow` or `[d]eny` - the decision applies to the rest of the
  current Drop run, but is not saved for future runs.
- `[A]llow always` or `[D]eny always` - the decision is appended as a
  firewall rule to `saved_rule_file` and applies to the current and
  future Drop runs.

