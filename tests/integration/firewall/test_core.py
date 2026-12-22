# Copyright 2026 Jan Wrobel <jan@mixedbit.org>
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from base import write
from firewall.base import (Config, FirewallConfig, FirewallTestBase,
                           TEST_DOMAIN, TEST_IP)


class TestFirewallCore(FirewallTestBase):
    nft_error = 'Operation not permitted'

    def test_env_config_enables_firewall(self):
        # When base config saved by tests has no firewall section, the
        # generated environment-specific config should enable the
        # firewall.
        self.drop_init()
        # Unlike with TestNet.test_forwarding_from_host, TEST_IP is an
        # external address, accessible to the sandbox without port
        # forwarding configured.
        self.assert_echo_denied()
        self.assert_echo_denied(proto='udp')

    def test_allowed_with_no_firewall_section(self):
        # Compatibility with configs created before the firewall was
        # added: no [net.firewall] section means no firewall.
        self.drop_init()
        write('extends = "./base.toml"\n', self.env_config_path())
        self.assert_echo_allowed(expect_logs=False)
        self.assert_echo_allowed(proto='udp', expect_logs=False)

    def test_firewall_disabled(self):
        self.drop_init()
        fw_config = FirewallConfig(enabled=False, default_action='deny')
        self.assert_echo_allowed(fw_config, expect_logs=False)

    def test_log_disabled(self):
        self.drop_init()
        fw_config = FirewallConfig(log=False, default_action='deny')
        self.assert_echo_denied(fw_config, expect_logs=False)

    def test_nft_denied(self):
        # Removing the firewall rules from the sandbox must fail, also
        # as root.
        self.drop_init()
        config = Config(firewall=FirewallConfig(default_action='deny'))
        for flag in ['', '-r ']:
            with self.subTest(flag=flag):
                result = self.drop_run(f'{flag}nft flush ruleset',
                                       config=config)
                self.assertNotEqual(0, result.returncode)
                self.assertIn(self.nft_error, result.stderr)

    def write_rule_file(self, name, rules):
        """Writes rules, one per line, to the config dir."""
        write(''.join(f'{r}\n' for r in rules), self.config_dir() / name)

    def test_rule_matching(self):
        # Load order: rule files in the listed order, inline rules,
        # saved rules. The last matching address rule wins.
        self.drop_init()
        denied_domain = 'denied.test'
        first = 'first.rules'
        self.write_rule_file(first, [
            f'allow {TEST_IP}:1201',  # used
            f'allow {TEST_IP}:1202',  # overridden by second
            # overridden by the broader deny in the second file
            f'allow {TEST_IP}:1205/tcp',
            f'allow {TEST_DOMAIN}',  # used
            f'allow {denied_domain}',  # overridden by second
        ])
        second = 'second.rules'
        self.write_rule_file(second, [
            f'deny {TEST_IP}:1202',  # used
            f'deny {TEST_IP}:1203',  # overridden by inline rule
            f'deny {TEST_IP}:1205',  # used, only for tcp
            f'deny {denied_domain}',  # used
        ])
        saved = 'saved.rules'
        self.write_rule_file(saved, [
            f'deny {TEST_IP}:1204',  # used
            f'allow {TEST_IP}:1205/udp',  # used
        ])
        fw_config = FirewallConfig(
            default_action='deny',
            rule_files=[first, second],
            rules=[
                f'allow {TEST_IP}:1203',  # used
                f'allow {TEST_IP}:1204',  # overridden by saved
                f'allow {TEST_IP}:1204/udp',  # overridden by saved
            ],
            saved_rule_file=saved)
        self.assert_echo_allowed(fw_config, port=1201)
        self.assert_echo_denied(fw_config, port=1202)
        self.assert_echo_allowed(fw_config, port=1203)
        self.assert_echo_denied(fw_config, port=1204)
        self.assert_echo_denied(fw_config, port=1204, proto='udp')
        self.assert_echo_denied(fw_config, port=1205)
        self.assert_echo_allowed(fw_config, port=1205, proto='udp')

        self.assert_lookup_allowed(fw_config)
        self.assert_lookup_denied(fw_config, domain=denied_domain)
        # No address rule, allowed by the domain rule.
        self.assert_echo_allowed(fw_config, domain=TEST_DOMAIN, port=1206)
        # The address rule takes precedence over the domain rule.
        self.assert_echo_denied(fw_config, domain=TEST_DOMAIN, port=1202)

    def test_localnet_preset(self):
        self.drop_init()
        deny_preset = self.config_dir() / 'localnet_deny.rules'
        ask_preset = self.config_dir() / 'localnet_ask.rules'
        deny_preset.unlink()
        ask_preset.unlink()
        fw_config = FirewallConfig(default_action='allow',
                                   rule_files=['localnet_deny.rules'])
        self.assert_echo_allowed(fw_config)
        # Recreated, because listed in rule_files.
        self.assertTrue(deny_preset.exists())
        self.assertFalse(ask_preset.exists())

        for addr, port, proto in [
                ('10.1.2.3', 80, 'tcp'),
                ('172.16.1.2', 80, 'tcp'),
                ('192.168.1.1', 80, 'tcp'),
                ('192.168.1.1', 53, 'udp'),
                ('100.64.1.2', 80, 'tcp'),
                ('169.254.169.254', 80, 'tcp'),
                ('224.0.0.251', 5353, 'udp'),
        ]:
            with self.subTest(addr=addr, proto=proto):
                self.assert_connection_denied(fw_config, addr, port=port,
                                              proto=proto)


class TestFirewallCoreGvisor(TestFirewallCore):
    runtime = 'gvisor'
    # gVisor doesn't support netfilter netlink sockets.
    nft_error = 'Unable to initialize Netlink socket: Protocol not supported'
