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
import subprocess
from pathlib import Path

from base import Config, FirewallConfig, TestBase
from echo_server import EchoServer

SETUP_TEST_IFACE = (Path(__file__).resolve().parent.parent
                    / 'setup_test_iface.sh')

# Keep in sync with setup_test_iface.sh
TEST_IP = '198.51.100.1'

class TestFirewall(TestBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        result = subprocess.run([SETUP_TEST_IFACE, '-c'], capture_output=True,
                                text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())
        # TODO: remove when the feature flag is removed
        os.environ['DROP_INPROGRESS_FIREWALL'] = '1'

    @classmethod
    def tearDownClass(cls):
        os.environ.pop('DROP_INPROGRESS_FIREWALL', None)
        super().tearDownClass()

    def run_echo(self, fw_config, proto, port):
        config = Config(firewall=fw_config)
        with EchoServer(TEST_IP, port, proto) as echo:
            flags = '-u -W 1' if proto == 'udp' else '-N'
            result = self.drop_run(
                f'bash -c "echo -n hello | '
                f'nc {flags} -w 1 -v {TEST_IP} {echo.port}"',
                config=config)
        return result, echo.requests

    def assert_echo_allowed(self, fw_config=None, proto='tcp', port=0):
        result, requests = self.run_echo(fw_config, proto, port)
        self.assertEqual(0, result.returncode)
        self.assertEqual('hello', result.stdout)
        if proto == 'tcp':
            self.assertIn('succeeded', result.stderr)
        self.assertEqual(1, requests)

    def assert_echo_denied(self, fw_config=None, proto='tcp', port=0):
        result, requests = self.run_echo(fw_config, proto, port)
        if proto == 'tcp':
            self.assertEqual(1, result.returncode)
            self.assertIn('Connection refused', result.stderr)
        else:
            self.assertEqual(0, result.returncode)
            self.assertEqual('', result.stdout)
            self.assertEqual('', result.stderr)
        self.assertEqual(0, requests)

    def test_allowed_with_no_firewall(self):
        self.drop_init()
        # Unlike with TestNet.test_forwarding_from_host, TEST_IP is an
        # external address, accessible to the sandbox without port
        # forwarding configured.
        self.assert_echo_allowed()
        self.assert_echo_allowed(proto='udp')

    def test_default_action_deny(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='deny')
        self.assert_echo_denied(fw_config)
        self.assert_echo_denied(fw_config, proto='udp')

    def test_default_action_allow(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='allow')
        self.assert_echo_allowed(fw_config)
        self.assert_echo_allowed(fw_config, proto='udp')

    def test_rule_deny_ip(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='allow',
                                   rules=[f'deny {TEST_IP}'])
        self.assert_echo_denied(fw_config)
        self.assert_echo_denied(fw_config, proto='udp')

    def test_rule_allow_ip(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='deny',
                                   rules=[f'allow {TEST_IP}'])
        self.assert_echo_allowed(fw_config)
        self.assert_echo_allowed(fw_config, proto='udp')

class TestFirewallGvisor(TestFirewall):
    runtime = 'gvisor'
