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

from firewall.base import FirewallConfig, FirewallTestBase


class TestFirewallCore(FirewallTestBase):
    def test_allowed_with_no_firewall(self):
        self.drop_init()
        # Unlike with TestNet.test_forwarding_from_host, TEST_IP is an
        # external address, accessible to the sandbox without port
        # forwarding configured.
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


class TestFirewallCoreGvisor(TestFirewallCore):
    runtime = 'gvisor'
