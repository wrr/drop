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

from firewall.base import FirewallConfig, FirewallTestBase, TEST_DOMAIN


class TestDns(FirewallTestBase):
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
