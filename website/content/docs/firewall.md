---
title: Firewall
description: ""
weight: 5
---

Many sandboxed workflows need to contact only a handful of external
services. This makes filtering outgoing traffic of a sandbox much more
practical than filtering outgoing traffic of the whole host, where
programs, such as web browsers, connect to a multitude of
destinations.

Filtering with interactive prompts is especially useful because
unexpected outgoing connections can reveal malicious code, which
often contacts an attacker-controlled server to receive commands or
upload the user's data.

{{< asciinema file="drop-firewall-demo.cast" speed="1" poster="npt:0:6" >}}

With the firewall enabled, Drop starts a DNS server which listens for
DNS queries in the sandbox network namespace, but runs in the host
process namespace, so it is well isolated from the sandbox. The server
ensures only queries for allowed domains reach the actual DNS server.

The firewall also uses the Netfilter machinery to make filtering
decisions when new connection attempts are made. This logic also runs
within the host process namespace, so it is isolated from sandboxed
processes.

Because all of this happens in the sandbox network namespace, the
firewall doesn't require root and its Netfilter rules apply only
within the sandbox. If the host has its own filtering rules, they are
of course still applied on top of Drop rules.

{{< include "images/drop-firewall.svg" >}}

## Enabling the firewall

The firewall is enabled when the config has a
[`[net.firewall]`]({{< ref "configuration.md#netfirewall" >}}) setting
and [`net.mode`]({{< ref "configuration.md#mode" >}}) is
`"isolated"` (the default). The TOML configs created by `drop init`
enable the firewall.

To disable the firewall, set in `base.toml` or in an environment's
config:

```
[net.firewall]
enabled = false
```

Environment-specific configs and `base.toml` created before Drop 0.4
have no `[net.firewall]` setting, so the firewall stays disabled for
existing environments until the setting is added to one of these
files.

## Interactive prompt

The firewall `ask` action displays an interactive prompt with the
details of a DNS query or a connection. The user can choose:

- `allow` or `deny` - the decision applies to the rest of the
  current Drop run, but is not saved for future runs.
- `always allow` or `always deny` - the decision is appended as a
  firewall rule to [`saved_rule_file`]({{< ref "configuration.md#saved_rule_file" >}}) and applies
  to the current and future Drop runs.

`saved_rule_file` can be edited at any time to inspect and remove
saved rules.

## Rules

Firewall rules determine the action to perform with the outgoing
traffic. The supported actions are:

- `ask` - display the interactive prompt.
- `deny` - deny the connection or the DNS query.
- `allow` - allow the connection or the DNS query.

The firewall supports domain rules and IP address rules.

### Domain rules

Domain rules are matched during the DNS resolution. The rules have the
following form:

```
<ask|deny|allow> <domain>
```

for example:

```
allow example.com
ask wikipedia.org
deny evil.com
```

A rule doesn't match subdomains: `allow example.com` doesn't allow
`www.example.com`.

Queries for denied domains result in an `NXDOMAIN` response and do not
reach the internet. This prevents DNS exfiltration, as long as the
firewall doesn't allow connections to other DNS servers.

If a domain is allowed, the firewall allows subsequent connections to
all IP addresses of the domain with all protocols and ports, unless
there are IP address rules that match these subsequent connections.

### IP address rules

IP address rules are handled when a connection is established. The
rules have the following form:

```
<ask|deny|allow> <IP address or IP address range>[:port1,port2,...][/proto]
```

for example:

```
# IPv4 plain address
ask 203.0.113.23
# IPv4 address with port
allow 192.0.2.0:443
# IPv4 address with port and protocol
deny 192.0.2.0:80/tcp
# IPv4 address range
ask 10.0.0.0/8
# IPv4 address range with multiple ports and protocol
allow 192.0.2.0/24:443,21,156/tcp

# IPv6 plain address
ask [2001:db8:85a3::8a2e:370:7334]
# IPv6 address with port
deny [2001:4860:4860::8888]:53
# IPv6 address range with multiple ports and protocol
allow [fd00::/8]:443,21/tcp
```

Denied connections result in connection resets for TCP and ICMP errors
for UDP. This allows the clients to detect the failures quickly,
without timeouts.

If a rule specifies no ports, it matches all ports. If it specifies no
protocol, it matches all protocols.

### Rule matching order

When a connection is made, IP address rules are matched against the
connection parameters. If multiple rules match the connection, the
rule loaded last is used. Rules are loaded in the following order:

1) Rules from files specified in [`rule_files`]({{< ref
"configuration.md#rule_files" >}}) in the order the files are listed.
2) Inline rules specified on the [`rules`]({{< ref
"configuration.md#rules" >}}) list.
3) Rules from the [`saved_rule_file`]({{< ref
"configuration.md#saved_rule_file" >}}), which includes all the prompt
answers.

If no IP address rule matches the connection, but the IP address
belongs to a domain that was allowed during a DNS lookup, the
connection is allowed. Otherwise the [`default_action`]({{< ref "configuration.md#default_action" >}}) is used.

#### Examples

An exception to a rule should be defined after it:

```
deny 192.168.0.0/16
# Overrides the broad deny, because it is defined after it:
allow 192.168.1.50:80/tcp
```

With the default order of preset rule files, the connection to a
local network DNS server at `192.168.1.1:53` is denied, because the
broad `dns_deny.rules` is listed after the `localnet_ask.rules`:

```
rule_files = ["localnet_ask.rules", "dns_deny.rules"]
```

In contrast, with the following order, the connection to
`192.168.1.1:53` shows an interactive prompt, because
the `localnet_ask.rules` is listed after the `dns_deny.rules`:

```
rule_files = ["dns_deny.rules", "localnet_ask.rules"]
```

### Presets

Drop creates preset rule files in the config directory, which can
be listed in [`rule_files`]({{< ref "configuration.md#rule_files" >}}):

- `localnet_ask.rules` - asks before connecting to local network
  addresses (used by the default `base.toml`).
- `localnet_deny.rules` - denies connections to local network
   addresses.
- `dns_deny.rules` - denies DNS queries to DNS servers other than
  Drop's own, on ports 53 and 853 (used by the default `base.toml`).

The localnet presets cover private IPv4 and IPv6 ranges, link-local and
multicast addresses. Because IP address rules take priority over
domain rules, they also apply when an allowed domain resolves
to a local address, which mitigates DNS rebinding.

Public addresses of your network aren't covered. To include
them, add a rule with your network's prefix (see `ip addr`).

### Shared IP addresses

An IP address can be shared by many domains. A lookup for an allowed
domain will allow subsequent connections to the returned IP address,
even if this address is also used by a denied domain.

For example, say a DNS lookup for an allowed domain
`example.com` returns an IP address `203.0.113.23` which is an address
of an HTTP reverse proxy shared between `example.com` and
`evil.com`. DNS requests resolving the denied `evil.com` will still
fail. But a direct connection to `203.0.113.23` will be allowed, and
this direct connection can be used to make an HTTP request to
`evil.com`. The firewall doesn't work on application level and doesn't
examine content of HTTP requests.
