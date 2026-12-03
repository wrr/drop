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
import shlex
import subprocess

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from base import Config, FirewallConfig, TestBase, read
from echo_server import EchoServer

SETUP_TEST_IFACE = (Path(__file__).resolve().parent.parent
                    / 'setup_test_iface.sh')

# Keep in sync with setup_test_iface.sh
TEST_IP = '198.51.100.1'


@dataclass(frozen=True)
class LogEntry:
    time: datetime
    level: str
    msg: str
    pid: int
    destination: str
    action: str

    @classmethod
    def parse(cls, line):
        # shlex handles slog's quoting of values with spaces.
        try:
            fields = dict(kv.split('=', 1) for kv in shlex.split(line))
            return cls(
                time=datetime.fromisoformat(fields['time']),
                level=fields['level'],
                msg=fields['msg'],
                pid=int(fields['pid']),
                destination=fields['destination'],
                action=fields['action'],
            )
        except (KeyError, ValueError) as ex:
            raise ValueError(f'Invalid log line: {line}') from ex


def log(log_path):
    return [LogEntry.parse(l) for l in read(log_path).splitlines()]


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

    def log_path(self):
        return self.env_dir() / 'log' / 'firewall.log'

    def run_echo(self, fw_config, proto, port):
        config = Config(firewall=fw_config)
        with EchoServer(TEST_IP, port, proto) as echo:
            flags = '-u -W 1' if proto == 'udp' else '-N'
            result = self.drop_run(
                f'bash -c "echo -n hello | '
                f'nc {flags} -w 1 -v {TEST_IP} {echo.port}"',
                config=config)
        return result, echo

    def check_connection_log(self, action, proto, port, expect_logs):
        log_path = self.log_path()
        if not log_path.exists():
            if expect_logs:
                self.fail(f'Firewall log file missing {log_path}')
            return
        if not expect_logs:
            self.fail(f'Firewall log file unexpectedly present {log_path}')
        entries = log(log_path)
        self.assertTrue(entries, f'Firewall log empty {log_path}')
        entry = entries[-1]
        self.assertEqual('INFO', entry.level)
        self.assertEqual('connect', entry.msg)
        self.assertEqual(f'{TEST_IP}:{port}/{proto}', entry.destination)
        self.assertEqual(action, entry.action)

    def assert_echo_allowed(self, fw_config=None, proto='tcp', port=0,
                            expect_logs=True):
        result, server = self.run_echo(fw_config, proto, port)
        self.assertEqual(0, result.returncode)
        self.assertEqual('hello', result.stdout)
        if proto == 'tcp':
            self.assertIn('succeeded', result.stderr)
        self.assertEqual(1, server.requests)
        self.check_connection_log('allow', proto, server.port, expect_logs)

    def assert_echo_denied(self, fw_config=None, proto='tcp', port=0,
                           expect_logs=True):
        result, server = self.run_echo(fw_config, proto, port)
        if proto == 'tcp':
            self.assertEqual(1, result.returncode)
            self.assertIn('Connection refused', result.stderr)
        else:
            self.assertEqual(0, result.returncode)
            self.assertEqual('', result.stdout)
            self.assertEqual('', result.stderr)
        self.assertEqual(0, server.requests)
        self.check_connection_log('deny', proto, server.port, expect_logs)

    def test_allowed_with_no_firewall(self):
        self.drop_init()
        # Unlike with TestNet.test_forwarding_from_host, TEST_IP is an
        # external address, accessible to the sandbox without port
        # forwarding configured.
        self.assert_echo_allowed(expect_logs=False)
        self.assert_echo_allowed(proto='udp', expect_logs=False)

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

    def test_rule_allow_ip_with_port(self):
        self.drop_init()
        test_port = 1123
        fw_config = FirewallConfig(default_action='deny',
                                   rules=[f'allow {TEST_IP}:{test_port}'])
        self.assert_echo_allowed(fw_config, port=test_port)
        self.assert_echo_allowed(fw_config, proto='udp', port=test_port)
        self.assert_echo_denied(fw_config, port=test_port + 1)
        self.assert_echo_denied(fw_config, proto='udp', port=test_port + 1)


class TestFirewallGvisor(TestFirewall):
    runtime = 'gvisor'
