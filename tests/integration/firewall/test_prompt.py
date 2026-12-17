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
import re
import threading

from base import ENV_ID
from terminal import allocate_pty
from firewall.base import (Config, FirewallConfig, FirewallTestBase,
                           TEST_DOMAIN, TEST_IP, read)


# Drop asks the terminal for the cursor position before showing a
# prompt.
CURSOR_POSITION_QUERY = '\x1b[6n'
# Cursor on the first row, so the prompt fits below without scrolling.
CURSOR_POSITION_REPORT = b'\x1b[1;1R'


def strip_csi(s):
    """Removes terminal control sequences, such as styles, from s."""
    return re.sub(r'\x1b\[[0-9;?]*[@-~]', '', s)


def extract_port(destination):
    """Returns the port from a log destination, 'ip:port/proto'."""
    port = destination.rpartition(':')[2].partition('/')[0]
    return int(port)


class PromptAnswerer:
    """Answers the firewall prompt shown on pty by pressing key.

    If key is None, only reads the output and leaves the prompt
    unanswered. Runs in a thread, so the test can run Drop in the
    foreground.
    """

    def __init__(self, pty, key):
        self.pty = pty
        self.key = key
        self._output = ''
        self.answered = False
        self._cursor_queries_answered = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run)

    @property
    def output(self):
        """The pty output, without control sequences."""
        return strip_csi(self._output)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join()
        # Output written after the last read.
        self._output += self.pty.read()

    def _run(self):
        while not self._stop.is_set():
            self._output += self.pty.read(timeout=0.05)
            # Searched in the whole output, so a query split between
            # reads is also answered.
            while (self._output.count(CURSOR_POSITION_QUERY) >
                   self._cursor_queries_answered):
                # Not answering this query is supported, but adds
                # 500ms response wait time before the prompt is shown.
                os.write(self.pty.parent, CURSOR_POSITION_REPORT)
                self._cursor_queries_answered += 1
            # The choices are printed only once Drop accepts keys.
            if self.key is not None and '[a] allow' in self.output:
                os.write(self.pty.parent, self.key)
                self.answered = True
                return


class TestPrompt(FirewallTestBase):

    def test_ask_fallback_deny(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='ask', ask_fallback='deny')
        self.assert_echo_denied(fw_config)
        self.assertIsNone(self.log_entry().prompt)
        self.assert_echo_denied(fw_config, proto='udp')
        self.assertIsNone(self.log_entry().prompt)

    def test_ask_fallback_allow(self):
        self.drop_init()
        fw_config = FirewallConfig(default_action='ask', ask_fallback='allow')
        self.assert_echo_allowed(fw_config)
        self.assertIsNone(self.log_entry().prompt)
        self.assert_echo_allowed(fw_config, proto='udp')
        self.assertIsNone(self.log_entry().prompt)

    @allocate_pty
    def test_prompt_allow(self, pty):
        self.drop_init()
        fw_config = FirewallConfig(default_action='ask', ask_fallback='deny')
        with PromptAnswerer(pty, b'a') as answerer:
            self.assert_echo_allowed(fw_config, stdin=pty.child)
        self.assertTrue(answerer.answered)
        self.assertRegex(answerer.output,
                         rf'Allow connections to {re.escape(TEST_IP)} '
                         r'port \d+/tcp\?')
        self.assertEqual('a', self.log_entry().prompt)

    @allocate_pty
    def test_prompt_deny(self, pty):
        self.drop_init()
        fw_config = FirewallConfig(default_action='ask', ask_fallback='allow')
        with PromptAnswerer(pty, b'd') as answerer:
            self.assert_echo_denied(fw_config, stdin=pty.child, proto='udp')
        self.assertTrue(answerer.answered)
        self.assertRegex(answerer.output,
                         rf'Allow connections to {re.escape(TEST_IP)} '
                         r'port \d+/udp\?')
        self.assertEqual('d', self.log_entry().prompt)

    @allocate_pty
    def test_prompt_allow_lookup(self, pty):
        self.drop_init()
        fw_config = FirewallConfig(default_action='ask', ask_fallback='deny')
        with PromptAnswerer(pty, b'a') as answerer:
            self.assert_lookup_allowed(fw_config, stdin=pty.child)
        self.assertTrue(answerer.answered)
        self.assertIn(f'Allow connections to {TEST_DOMAIN}?', answerer.output)
        self.assertEqual('a', self.log_entry().prompt)

    @allocate_pty
    def test_prompt_deny_lookup(self, pty):
        self.drop_init()
        fw_config = FirewallConfig(default_action='ask', ask_fallback='allow')
        with PromptAnswerer(pty, b'd') as answerer:
            self.assert_lookup_denied(fw_config, stdin=pty.child)
        self.assertTrue(answerer.answered)
        self.assertIn(f'Allow connections to {TEST_DOMAIN}?', answerer.output)
        self.assertEqual('d', self.log_entry().prompt)

    @allocate_pty
    def test_prompt_always_allow_ip(self, pty):
        self.drop_init()
        saved_rule_file = 'test.rules'
        fw_config = FirewallConfig(default_action='ask', ask_fallback='deny',
                                   saved_rule_file=saved_rule_file)
        with PromptAnswerer(pty, b'A') as answerer:
            self.assert_echo_allowed(fw_config, stdin=pty.child)
        self.assertTrue(answerer.answered)
        entry = self.log_entry()
        self.assertEqual('A', entry.prompt)
        port = extract_port(entry.destination)
        self.assertIn(f'Allow connections to {TEST_IP} port {port}/tcp?',
                      answerer.output)
        saved_rules = read(self.config_dir() / saved_rule_file)
        self.assertEqual(f'allow {TEST_IP}:{port}/tcp\n', saved_rules)
        # Ensure the saved rule is loaded.
        fw_config = FirewallConfig(default_action='deny',
                                   saved_rule_file=saved_rule_file)
        self.assert_echo_allowed(fw_config, port=port)

    @allocate_pty
    def test_prompt_always_deny_ip(self, pty):
        self.drop_init()
        saved_rule_file = 'test.rules'
        fw_config = FirewallConfig(default_action='ask', ask_fallback='allow',
                                   saved_rule_file=saved_rule_file)
        with PromptAnswerer(pty, b'D') as answerer:
            self.assert_echo_denied(fw_config, stdin=pty.child, proto='udp')
        self.assertTrue(answerer.answered)
        entry = self.log_entry()
        self.assertEqual('D', entry.prompt)
        port = extract_port(entry.destination)
        self.assertIn(f'Allow connections to {TEST_IP} port {port}/udp?',
                      answerer.output)
        saved_rules = read(self.config_dir() / saved_rule_file)
        self.assertEqual(f'deny {TEST_IP}:{port}/udp\n', saved_rules)
        # Ensure the saved rule is loaded.
        fw_config = FirewallConfig(default_action='allow',
                                   saved_rule_file=saved_rule_file)
        self.assert_echo_denied(fw_config, proto='udp', port=port)

    @allocate_pty
    def test_prompt_always_allow_domain(self, pty):
        self.drop_init()
        saved_rule_file = 'test.rules'
        fw_config = FirewallConfig(default_action='ask', ask_fallback='deny',
                                   saved_rule_file=saved_rule_file)
        with PromptAnswerer(pty, b'A') as answerer:
            self.assert_lookup_allowed(fw_config, stdin=pty.child)
        self.assertTrue(answerer.answered)
        self.assertIn(f'Allow connections to {TEST_DOMAIN}?', answerer.output)
        self.assertEqual('A', self.log_entry().prompt)
        saved_rules = read(self.config_dir() / saved_rule_file)
        self.assertEqual(f'allow {TEST_DOMAIN}\n', saved_rules)
        # Ensure the saved rule is loaded.
        fw_config = FirewallConfig(default_action='deny',
                                   saved_rule_file=saved_rule_file)
        self.assert_lookup_allowed(fw_config)

    @allocate_pty
    def test_prompt_always_deny_domain_default_saved_rule_file(self, pty):
        self.drop_init()
        fw_config = FirewallConfig(default_action='ask', ask_fallback='allow')
        with PromptAnswerer(pty, b'D') as answerer:
            self.assert_lookup_denied(fw_config, stdin=pty.child)
        self.assertTrue(answerer.answered)
        self.assertEqual('D', self.log_entry().prompt)
        saved_rules = read(self.config_dir() / f'{ENV_ID}.env.rules')
        self.assertEqual(f'deny {TEST_DOMAIN}\n', saved_rules)
        # Ensure the saved rule is loaded.
        fw_config = FirewallConfig(default_action='allow')
        self.assert_lookup_denied(fw_config)

    @allocate_pty
    def test_output_written_during_unanswered_prompt(self, pty):
        # When the sandboxed processes terminate while prompt is shown
        # (pty forwarding is paused), cleanup should discard the
        # prompt and resume forwarding to show any pending output to
        # the user.
        self.drop_init()
        config = Config(firewall=FirewallConfig(default_action='ask',
                                                ask_fallback='deny'))
        # The sleep lets the prompt open before bye is written.
        command = (f"sh -c 'echo start; getent ahostsv4 {TEST_DOMAIN} & "
                   "sleep 1; echo bye'")
        with PromptAnswerer(pty, None) as answerer:
            result = self.drop_run(command, config=config, stdin=pty.child,
                                   stdout=pty.child, stderr=pty.child)
        self.assertEqual(0, result.returncode)
        output = answerer.output
        prompt_pos = output.find(f'Allow connections to {TEST_DOMAIN}?')
        self.assertNotEqual(-1, prompt_pos, output)
        self.assertGreater(output.rfind('bye'), prompt_pos, output)

    @allocate_pty
    def test_prompt_ctrl_c(self, pty):
        self.drop_init()
        # Ctrl-C denies, the fallback isn't used.
        config = Config(firewall=FirewallConfig(default_action='ask',
                                                ask_fallback='allow'))
        command = f"sh -c 'getent ahostsv4 {TEST_DOMAIN}; echo after'"
        queries_before = self.dns.queries
        with PromptAnswerer(pty, b'\x03') as answerer:
            result = self.drop_run(command, config=config, stdin=pty.child,
                                   stdout=pty.child, stderr=pty.child)
        self.assertTrue(answerer.answered)
        # Ctrl-C is also passed to the program, which is killed by
        # SIGINT.
        self.assertEqual(130, result.returncode)
        self.assertNotIn('after', answerer.output)
        self.assertEqual(0, self.dns.queries - queries_before)
        entry = self.log_entry()
        self.assertEqual('deny', entry.action)
        self.assertEqual('Ctrl-C: prompt interrupted', entry.reason)
        self.assertIsNone(entry.prompt)


class TestPromptGvisor(TestPrompt):
    runtime = 'gvisor'
