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

from base import Config, FirewallConfig, TestBase, read  # noqa: F401
from echo_server import EchoServer
from firewall.dns_server import DnsServer


SETUP_TEST_IFACE = (Path(__file__).resolve().parent.parent
                    / 'setup_test_iface.sh')

# Keep in sync with setup_test_iface.sh
TEST_IP = '198.51.100.1'
# Resolved to TEST_IP by the test DNS server.
TEST_DOMAIN = 'example.test'


@dataclass(frozen=True)
class LogEntry:
    time: datetime
    level: str
    msg: str
    pid: int
    action: str
    # Set for connections.
    destination: str | None = None
    # Set for connections to addresses resolved from domains,
    # comma-separated.
    domains: str | None = None
    # Set for DNS queries.
    domain: str | None = None
    # Set when the user answered a prompt: the key pressed.
    prompt: str | None = None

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
                action=fields['action'],
                destination=fields.get('destination'),
                domains=fields.get('domains'),
                domain=fields.get('domain'),
                prompt=fields.get('prompt'),
            )
        except (KeyError, ValueError) as ex:
            raise ValueError(f'Invalid log line: {line}') from ex


def log(log_path):
    return [LogEntry.parse(l) for l in read(log_path).splitlines()]


class FirewallTestBase(TestBase):
    """Base class for Drop firewall integration tests."""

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

    def setUp(self):
        super().setUp()
        # Answers NXDOMAIN for other domains, so lookups never reach the
        # real network.
        self.dns = self.enterContext(DnsServer({TEST_DOMAIN: [TEST_IP]}))
        os.environ['DROP_TEST_FIREWALL_UPSTREAM_DNS'] = self.dns.address
        self.addCleanup(os.environ.pop, 'DROP_TEST_FIREWALL_UPSTREAM_DNS',
                        None)

    def log_path(self):
        return self.env_dir() / 'log' / 'firewall.log'

    def run_nc(self, fw_config, proto, addr, port, stdin=None):
        config = Config(firewall=fw_config)
        kwargs = {'stdin': stdin} if stdin is not None else {}
        flags = '-u -W 1' if proto == 'udp' else '-N'
        return self.drop_run(
            f'bash -c "echo -n hello | nc {flags} -w 10 -v {addr} {port}"',
            config=config, **kwargs)

    def run_echo(self, fw_config, proto, domain, port, stdin=None):
        with EchoServer(TEST_IP, port, proto) as echo:
            result = self.run_nc(fw_config, proto, domain or TEST_IP,
                                 echo.port, stdin)
        return result, echo

    def run_lookup(self, fw_config, domain, stdin=None):
        config = Config(firewall=fw_config)
        kwargs = {'stdin': stdin} if stdin is not None else {}
        queries_before = self.dns.queries
        result = self.drop_run(f'getent ahostsv4 {domain}', config=config,
                               **kwargs)
        return result, self.dns.queries - queries_before

    def assert_log_missing(self):
        log_path = self.log_path()
        self.assertFalse(log_path.exists(),
                         f'Firewall log file unexpectedly present {log_path}')

    def log_entry(self, idx=-1):
        log_path = self.log_path()
        if not log_path.exists():
            self.fail(f'Firewall log file missing {log_path}')
        entries = log(log_path)
        self.assertTrue(entries, f'Firewall log empty {log_path}')
        try:
            return entries[idx]
        except IndexError:
            self.fail(f'No log entry {idx}, {len(entries)} entries')

    def assert_connection_log(self, action, proto, port, domains=None,
                              log_idx=-1, addr=TEST_IP):
        entry = self.log_entry(log_idx)
        self.assertEqual('INFO', entry.level)
        self.assertEqual('connect', entry.msg)
        if ':' in addr:
            addr = f'[{addr}]'
        self.assertEqual(f'{addr}:{port}/{proto}', entry.destination)
        self.assertEqual(domains, entry.domains)
        self.assertEqual(action, entry.action)

    def assert_dns_log(self, action, domain, log_idx=-1):
        entry = self.log_entry(log_idx)
        self.assertEqual('INFO', entry.level)
        self.assertEqual('dns', entry.msg)
        self.assertEqual(domain, entry.domain)
        self.assertEqual(action, entry.action)

    def assert_echo_allowed(self, fw_config=None,
                            proto='tcp', domain=None, port=0,
                            expect_logs=True, stdin=None):
        result, server = self.run_echo(fw_config, proto, domain, port,
                                       stdin)
        self.assertEqual(0, result.returncode)
        self.assertEqual('hello', result.stdout)
        if proto == 'tcp':
            self.assertIn('succeeded', result.stderr)
        self.assertEqual(1, server.requests)
        if expect_logs:
            if domain:
                self.assert_dns_log('allow', domain, -2)
            self.assert_connection_log('allow', proto, server.port,
                                       domains=domain)
        else:
            self.assert_log_missing()

    def assert_echo_denied(self, fw_config=None, proto='tcp', domain=None,
                           port=0, expect_logs=True, stdin=None):
        result, server = self.run_echo(fw_config, proto, domain=domain,
                                       port=port, stdin=stdin)
        self.assert_nc_denied(result, proto)
        self.assertEqual(0, server.requests)
        if expect_logs:
            if domain:
                self.assert_dns_log('allow', domain, -2)
            self.assert_connection_log('deny', proto, server.port,
                                       domains=domain)
        else:
            self.assert_log_missing()

    def assert_nc_denied(self, result, proto):
        if proto == 'tcp':
            self.assertEqual(1, result.returncode)
            self.assertIn('Connection refused', result.stderr)
        else:
            self.assertEqual(0, result.returncode)
            self.assertEqual('', result.stdout)
            self.assertEqual('', result.stderr)

    def assert_connection_denied(self, fw_config, addr, port=80,
                                 proto='tcp'):
        """Asserts a connection to addr, an IP address with no server, is
        denied. For udp, only the log shows the connection was denied."""
        result = self.run_nc(fw_config, proto, addr, port)
        self.assert_nc_denied(result, proto)
        self.assert_connection_log('deny', proto, port, addr=addr)

    def assert_lookup_allowed(self, fw_config, domain=TEST_DOMAIN,
                              stdin=None):
        result, queries = self.run_lookup(fw_config, domain, stdin)
        self.assertEqual(0, result.returncode, result.stderr)
        # getent prints an address per socket type, address first.
        returned = {line.split()[0] for line in result.stdout.splitlines()}
        self.assertEqual(set(self.dns.domain_to_ips[domain]), returned)
        self.assertEqual(1, queries)
        self.assert_dns_log('allow', domain)

    def assert_lookup_denied(self, fw_config, domain=TEST_DOMAIN,
                             stdin=None):
        result, queries = self.run_lookup(fw_config, domain, stdin)
        # getent exit code for a key not found.
        self.assertEqual(2, result.returncode)
        self.assertEqual('', result.stdout)
        self.assertEqual(0, queries)
        self.assert_dns_log('deny', domain)
