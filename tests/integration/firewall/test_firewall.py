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
TEST_IP = "198.51.100.1"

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

    def test_request_allowed_with_no_firewall(self):
        self.drop_init()
        # Unlike with TestNet.test_forwarding_from_host, TEST_IP is an
        # external address, accessible to the sandbox without
        # port forwarding configured.
        with EchoServer(TEST_IP) as echo:
            result = self.drop_run(
                f'bash -c "echo -n hello | nc -N -w 1 {TEST_IP} {echo.port}"',
            )
        self.assertSuccess(result)
        self.assertEqual('hello', result.stdout)
        self.assertEqual(1, echo.requests)

    def test_default_action_deny(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action="deny")
        config = Config(firewall=fw_config)
        with EchoServer(TEST_IP) as echo:
            result = self.drop_run(
                'bash -c "echo -n hello | '
                f'nc -N -v -w 1 {TEST_IP} {echo.port}"',
                config=config
            )
        self.assertEqual(1, result.returncode)
        self.assertIn('Connection refused', result.stderr)
        self.assertEqual(0, echo.requests)

    def test_default_action_allow(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action="allow")
        config = Config(firewall=fw_config)
        with EchoServer(TEST_IP) as echo:
            result = self.drop_run(
                f'bash -c "echo -n hello | nc -N -w 1 {TEST_IP} {echo.port}"',
                config=config
            )
        self.assertSuccess(result)
        self.assertEqual('hello', result.stdout)
        self.assertEqual(1, echo.requests)

    def test_rule_deny(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action="allow",
                                   rules=[f"deny {TEST_IP}"])
        config = Config(firewall=fw_config)
        with EchoServer(TEST_IP) as echo:
            result = self.drop_run(
                'bash -c "echo -n hello | '
                f'nc -N -v -w 1 {TEST_IP} {echo.port}"',
                config=config
            )
        self.assertEqual(1, result.returncode)
        self.assertIn('Connection refused', result.stderr)
        self.assertEqual(0, echo.requests)

class TestFirewallGvisor(TestFirewall):
    runtime = 'gvisor'
