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

import os

from firewall.base import (Config, FirewallConfig, FirewallTestBase,
                           TEST_IP)
from firewall.dns_server import DnsServer

TEST_DOMAIN = 'example.test'


class TestDns(FirewallTestBase):
    def setUp(self):
        super().setUp()
        self.dns = self.enterContext(DnsServer({TEST_DOMAIN: [TEST_IP]}))
        # FirewallTestBase removes the variable after the test.
        os.environ['DROP_TEST_FIREWALL_UPSTREAM_DNS'] = self.dns.address

    def run_lookup(self, fw_config, domain):
        config = Config(firewall=fw_config)
        queries_before = self.dns.queries
        result = self.drop_run(f'getent ahostsv4 {domain}', config=config)
        return result, self.dns.queries - queries_before

    def assert_lookup_allowed(self, fw_config, domain=TEST_DOMAIN):
        result, queries = self.run_lookup(fw_config, domain)
        self.assertEqual(0, result.returncode, result.stderr)
        # getent prints an address per socket type, address first.
        returned = {line.split()[0] for line in result.stdout.splitlines()}
        self.assertEqual(set(self.dns.domain_to_ips[domain]), returned)
        self.assertEqual(1, queries)
        self.assert_dns_log('allow', domain)

    def assert_lookup_denied(self, fw_config, domain=TEST_DOMAIN):
        result, queries = self.run_lookup(fw_config, domain)
        # getent exit code for a key not found.
        self.assertEqual(2, result.returncode)
        self.assertEqual('', result.stdout)
        self.assertEqual(0, queries)
        self.assert_dns_log('deny', domain)

    def test_default_action_deny(self):
        self.drop_init()
        self.assert_lookup_denied(FirewallConfig(default_action='deny'))

    def test_default_action_allow(self):
        self.drop_init()
        self.assert_lookup_allowed(FirewallConfig(default_action='allow'))

    def test_rule_deny(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='allow',
                                   rules=[f'deny {TEST_DOMAIN}'])
        self.assert_lookup_denied(fw_config)

    def test_rule_allow(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='deny',
                                   rules=[f'allow {TEST_DOMAIN}'])
        self.assert_lookup_allowed(fw_config)

    def test_resolved_ip_allowed(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='deny',
                                   rules=[f'allow {TEST_DOMAIN}'])
        # TEST_IP is not resolved from any allowed domain, the echo
        # request should be denied.
        self.assert_echo_denied(fw_config)
        self.assert_echo_denied(fw_config, proto='udp')
        # The same TEST_IP is now resolved from allowed TEST_DOMAIN,
        # the request should be allowed.
        self.assert_echo_allowed(fw_config, domain=TEST_DOMAIN)
        self.assert_echo_allowed(fw_config, proto='udp', domain=TEST_DOMAIN)


class TestDnsGvisor(TestDns):
    runtime = 'gvisor'
