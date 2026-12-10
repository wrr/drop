# Copyright 2025 Jan Wrobel <jan@mixedbit.org>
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

import getpass
import os
import re
import subprocess
import tempfile
import unittest

import base

from pathlib import Path

from base import Config, ENV_ID, scoped_dir


class TestCore(base.TestBase):
    def test_exit_code_passed(self):
        self.drop_init()
        env_dir = self.env_dir(ENV_ID)
        self.assertTrue(os.path.exists(env_dir),
                        f'Env directory was not created: {env_dir}')

        result = self.drop_run('bash -c "exit 77"')
        self.assertEqual('', result.stderr)
        self.assertEqual(77, result.returncode)

    def test_uid_gid_mapping(self):
        self.drop_init()

        def uid_gid_from_stdout():
            return map(int, result.stdout.strip().split('\n'))

        uid = os.getuid()
        gid = os.getgid()

        # Drop should preserve current user UID/GID
        result = self.drop_run('bash -c "id -u; id -g"')
        self.assertSuccess(result)
        jail_uid, jail_gid = uid_gid_from_stdout()
        self.assertEqual(uid, jail_uid)
        self.assertEqual(gid, jail_gid)

        # In root mode (-r flag), Drop should use UID/GID 0
        result = self.drop_run('-r bash -c "id -u; id -g"')
        self.assertSuccess(result)
        jail_uid, jail_gid = uid_gid_from_stdout()
        self.assertEqual(0, jail_uid),
        self.assertEqual(0, jail_gid)

    def test_capabilities_dropping(self):
        # With -r the sandboxed process runs as uid 0 but must not
        # regain capabilities. Without CAP_SYS_ADMIN, privileged
        # operations like bind mounting are denied: bind mounting /proc
        # over /tmp fails with permission denied.
        self.drop_init()
        for flag in ['', '-r ']:
            result = self.drop_run(f'{flag}mount --bind /proc /tmp')
            self.assertNotEqual(0, result.returncode)
            self.assertIn('mount: /tmp', result.stderr.lower())

    def test_process_isolation(self):
        self.drop_init()
        result = self.drop_run('bash -c "sleep 10 & ps aux --noheaders"')
        self.assertSuccess(result)

        # expect three processes in the sandbox
        ps_lines = result.stdout.strip().split('\n')
        self.assertEqual(3, len(ps_lines))

        # the first process should be bash - the init process with
        # pid 1.
        user = getpass.getuser()
        init_process = rf'^{user}\s+1\s+.*bash.*'
        self.assertTrue(re.match(init_process, ps_lines[0]),
                        f'Unexpected ps output: {ps_lines[0]}')

        # the second should be 'sleep'
        ps_process = rf'^{user}\s+\d+\s+.*sleep.*'
        self.assertTrue(re.match(ps_process, ps_lines[1]),
                        f'Unexpected ps output: {ps_lines[1]}')

        # the third should be 'ps aux ...'
        ps_process = rf'^{user}\s+\d+\s+.*ps aux --noheaders.*'
        self.assertTrue(re.match(ps_process, ps_lines[2]),
                        f'Unexpected ps output: {ps_lines[2]}')

    def test_environ_exposed_vars(self):
        self.drop_init()
        os.environ['FOO'] = 'bar'

        try:
            # Env variables should not be automatically exposed.
            cmd = 'bash -c "echo $FOO"'
            result = self.drop_run(cmd)
            self.assertSuccess(result)
            self.assertEqual('', result.stdout.strip())

            config = Config(environ_exposed_vars=['FOO', 'PATH'])
            result = self.drop_run(cmd, config=config)
            self.assertSuccess(result)
            self.assertEqual('bar', result.stdout.strip())

        finally:
            del os.environ['FOO']

    def test_environ_set_vars(self):
        self.drop_init()
        os.environ['FOO'] = 'bar'

        try:
            config = Config(environ_set_vars=['FOO=baz'])
            result = self.drop_run('bash -c "echo $FOO"', config=config)
            self.assertSuccess(result)
            self.assertEqual('baz', result.stdout.strip())

        finally:
            del os.environ['FOO']

    def test_environ_clear_path(self):
        self.drop_init()
        config = Config(environ_set_vars=['PATH='])
        result = self.drop_run('ls', config=config)
        self.assertNotEqual(0, result.returncode)
        self.assertIn('command not found', result.stderr)

    def test_command_not_found(self):
        self.drop_init()
        cmd_dir = Path.home() / 'drop-test-data'
        with scoped_dir(cmd_dir):
            cmd_path = cmd_dir / 'drop-test-cmd'
            base.write('#!/bin/sh\necho hello\n', cmd_path)
            os.chmod(cmd_path, 0o755)

            path='PATH=/usr/bin:/bin'
            path_with_cmd = f'{path}:{cmd_dir}'
            exposed = Config(mounts=[str(cmd_dir)], environ_set_vars=[path])

            # An absolute path.
            result = self.drop_run(cmd_path, config=exposed)
            self.assertSuccess(result)
            self.assertEqual('hello', result.stdout.strip())

            not_exposed = Config(environ_set_vars=[path])
            result = self.drop_run(cmd_path, config=not_exposed)
            self.assertNotEqual(0, result.returncode)
            self.assertIn('command not found', result.stderr)

            # A name in a dir that PATH points to.
            exposed_on_path = Config(
                mounts=[str(cmd_dir)], environ_set_vars=[path_with_cmd])
            result = self.drop_run(
                'drop-test-cmd', config=exposed_on_path)
            self.assertSuccess(result)
            self.assertEqual('hello', result.stdout.strip())

            # cmd exposed, but not on PATH
            result = self.drop_run('drop-test-cmd', config=exposed)
            self.assertNotEqual(0, result.returncode)
            self.assertIn('command not found', result.stderr)

            # A name relative to the cwd.
            result = self.drop_run(
                './drop-test-cmd', config=exposed, cwd=cmd_dir)
            self.assertSuccess(result)
            self.assertEqual('hello', result.stdout.strip())

            # cmd name without ./ should not search the cwd.
            result = self.drop_run(
                'drop-test-cmd', config=exposed, cwd=cmd_dir)
            self.assertNotEqual(0, result.returncode)
            self.assertIn('command not found', result.stderr)

            # Relative PATH entries that expose CWD, which by Unix
            # convention work, do not work with gVisor and are also
            # skipped with Drop.
            path_with_cwd = f'{path}:'
            exposed_on_cwd = Config(
                mounts=[str(cmd_dir)], environ_set_vars=[path_with_cwd])
            result = self.drop_run(
                'drop-test-cmd', config=exposed_on_cwd, cwd=cmd_dir)
            self.assertNotEqual(0, result.returncode)
            self.assertIn('command not found', result.stderr)

    def test_drop_env_set(self):
        self.drop_init()
        result = self.drop_run('bash -c "echo $DROP_ENV"')
        self.assertSuccess(result)

        drop_env = result.stdout.strip()
        self.assertEqual(ENV_ID, drop_env)

    def test_open_fds_not_passed_to_sandbox(self):
        self.drop_init()
        try:
            # Start Drop with many additional open file descriptors,
            # sandboxed process should not have access to these file
            # descriptors, but only to stdin, stdout and stderr.
            pass_fds = []
            for x in range(10):
                pass_fds.extend(os.pipe())
            result = self.drop_run('ls /proc/1/fd/', pass_fds=pass_fds)
            self.assertSuccess(result)
            fds = [int(fd) for fd in result.stdout.splitlines()]
            # Except 4 open FDs, because one is used by 'ls' to read
            # content of the /proc/1/fd dir
            self.assertEqual([0, 1, 2, 3], fds)
        finally:
            for fd in pass_fds:
                os.close(fd)

    def test_change_drop_home_dir(self):
        """Test that DROP_HOME env var is respected"""
        drop_home = self.new_drop_home()
        self.drop_init(ENV_ID, drop_home=drop_home)
        result = self.drop_run('ls', drop_home=drop_home)
        self.assertSuccess(result)

        # Verify env dir was created in custom DROP_HOME
        expected_env_dir = self.env_dir(ENV_ID, drop_home)
        self.assertTrue(os.path.exists(expected_env_dir),
                        f'Drop env was not created in {expected_env_dir}')

        # Verify nothing was created in the default DROP_HOME
        default_env_dir = self.env_dir(ENV_ID)
        self.assertFalse(os.path.exists(default_env_dir),
                         f'Drop env should not exist in {default_env_dir}')

    def test_invalid_drop_home_dir(self):
        cases = [
            ('~/drop-home', "cannot start with shell metacharacter '~'"),
            ('drop-home', 'path must be absolute'),
            (os.environ['HOME'], 'cannot point to the whole home directory'),
        ]
        for drop_home, error in cases:
            with self.subTest(drop_home=drop_home):
                result = self.drop('ls', drop_home=drop_home)
                self.assertNotEqual(0, result.returncode)
                self.assertIn(error, result.stderr)

    def test_xdg_dirs(self):
        home_dir = tempfile.mkdtemp(prefix='drop-e2e-user-home-')
        self.addCleanup(base.rm_tree, home_dir)
        data_dir = Path(home_dir) / 'xdg-data'
        config_dir = Path(home_dir) / 'xdg-config'
        env = os.environ.copy()
        env.pop('DROP_HOME', None)
        env.update(HOME=home_dir,
                   TMPDIR=self.tmp_dir,
                   XDG_DATA_HOME=str(data_dir),
                   XDG_CONFIG_HOME=str(config_dir))
        result = self.wait_process_completed(
            self.run_background(f'{os.getcwd()}/drop init {ENV_ID}', env=env))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(os.path.exists(data_dir / 'drop/envs' / ENV_ID))
        self.assertTrue(os.path.exists(config_dir / 'drop' / f'{ENV_ID}.toml'))
        self.assertFalse(os.path.exists(Path(home_dir) / '.local'))
        self.assertFalse(os.path.exists(Path(home_dir) / '.config'))

    def test_relative_xdg_dirs_ignored(self):
        home_dir = tempfile.mkdtemp(prefix='drop-e2e-user-home-')
        self.addCleanup(base.rm_tree, home_dir)
        env = os.environ.copy()
        env.pop('DROP_HOME', None)
        env.update(HOME=home_dir,
                   TMPDIR=self.tmp_dir,
                   XDG_DATA_HOME='invalid/',
                   XDG_CONFIG_HOME='~/invalid')
        result = self.wait_process_completed(
            self.run_background(f'{os.getcwd()}/drop init {ENV_ID}',
                                env=env, cwd=home_dir))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(
            os.path.exists(Path(home_dir) / '.local/share/drop/envs' / ENV_ID))
        self.assertTrue(
            os.path.exists(Path(home_dir) / '.config/drop' / f'{ENV_ID}.toml'))

    def test_list_environments(self):
        drop_home = self.new_drop_home()
        result = self.drop('ls', drop_home=drop_home)
        self.assertSuccess(result)
        self.assertEqual('', result.stdout.strip())

        env_ids = ['env1', 'env2', 'env3']
        for env_id in env_ids:
            self.drop_init(env_id, drop_home=drop_home)
            result = self.drop_run('true', env_id=env_id, drop_home=drop_home)
            self.assertSuccess(result)

        result = self.drop('ls', drop_home=drop_home)
        self.assertSuccess(result)

        listed_envs = result.stdout.strip().split('\n')
        self.assertCountEqual(env_ids, listed_envs)

    def test_list_environments_rejects_args(self):
        result = self.drop('ls foo')
        self.assertNotEqual(0, result.returncode)
        self.assertIn('usage: drop ls', result.stderr)

    def test_cannot_overwrite_input_files_passed_via_std_streams(self):
        """Test that sandboxed process cannot modify files passed via stdin.

        When a file is passed to drop via stream redirection, a sandboxed
        process should not be able to modify the original file by writing
        to /proc/self/fd/N.
        """
        self.drop_init()
        original_content = b'original'
        with tempfile.NamedTemporaryFile() as input_file:
            input_file.write(original_content)
            input_file.seek(0)

            # Try to overwrite the file via /proc/self/fd/0 from inside sandbox
            result = self.drop_run(
                'bash -c "echo -n modified > /proc/self/fd/0"',
                stdin=input_file)
            if self.runtime == 'gvisor':
                # gVisor can't reopen the read-only pipe fd for writing.
                self.assertNotEqual(0, result.returncode)
                self.assertIn('Bad file descriptor', result.stderr)
            else:
                # On native the write reopens the pipe's other end and
                # succeeds, but lands in the pipe and doesn't modify
                # the original file.
                self.assertSuccess(result)


            input_file.seek(0)
            actual_content = input_file.read()

        self.assertEqual(original_content, actual_content)

    def test_exits_when_stdin_stays_open(self):
        self.drop_init()
        # A pipe this process keeps the write end of: nothing is ever
        # sent, and the sandbox never sees an EOF.
        stdin_read, stdin_write = os.pipe()
        try:
            process = self.drop_run_background(
                'bash -c "echo program finished"', stdin=stdin_read)
            self.addCleanup(process.stdout.close)
            self.addCleanup(process.stderr.close)
            self.assertEqual('program finished\n', process.stdout.readline())
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.fail('drop did not exit after the sandboxed program '
                          'finished, because stdin is still open')
            self.assertEqual(0, process.returncode)
        finally:
            os.close(stdin_read)
            os.close(stdin_write)

    def test_remove_environment(self):
        drop_home = self.new_drop_home()

        env_ids = ['env1', 'env2', 'env3']
        for env_id in env_ids:
            self.drop_init(env_id, drop_home=drop_home)

        result = self.drop('ls', drop_home=drop_home)
        self.assertSuccess(result)
        listed_envs = result.stdout.strip().split('\n')
        self.assertCountEqual(env_ids, listed_envs)

        config_dir = self.config_dir(drop_home)
        env1_config = config_dir / 'env1.toml'
        self.assertTrue(env1_config.exists())
        # Written by the firewall when saved_rule_file is not set.
        env1_rules = config_dir / 'env1.env.rules'
        env2_rules = config_dir / 'env2.env.rules'
        base.write('allow example.com\n', env1_rules)
        base.write('allow example.com\n', env2_rules)
        result = self.drop('rm env1', drop_home=drop_home)
        self.assertSuccess(result)
        self.assertFalse(env1_config.exists())
        self.assertFalse(env1_rules.exists())
        self.assertTrue(env2_rules.exists())

        result = self.drop('ls', drop_home=drop_home)
        self.assertSuccess(result)
        listed_envs = result.stdout.strip().split('\n')
        self.assertCountEqual(['env2', 'env3'], listed_envs)

        # Test removing non-existent environment
        result = self.drop('rm missing', drop_home=drop_home)
        self.assertEqual(1, result.returncode)
        self.assertIn('environment does not exist', result.stderr)

        # Test removing environment with running instance
        # Start a background Drop instance in env2
        process = self.drop_run_background(
            'bash -c "echo ready; sleep 60"',
            env_id='env2', drop_home=drop_home)
        # Wait for the child to be running, which guarantees the
        # parent has created and locked the run directory.
        output = process.stdout.readline()
        self.assertEqual('ready\n', output)
        result = self.drop('rm env2', drop_home=drop_home)
        self.assertEqual(1, result.returncode)
        self.assertIn('environment is used by running drop instances',
                      result.stderr.lower())

        # Clean up the background process
        self.kill_process(process)
        # After killing the process, removal should work
        result = self.drop('rm env2', drop_home=drop_home)
        self.assertSuccess(result)

        # Verify only env3 remains
        result = self.drop('ls', drop_home=drop_home)
        self.assertSuccess(result)
        self.assertEqual('env3', result.stdout.strip())

    def test_version(self):
        result = self.drop('--version')
        self.assertSuccess(result)
        m = re.fullmatch(r'drop version (\S+)\n', result.stdout)
        self.assertTrue(m,
                        f'Unexpected --version output: {result.stdout!r}')
        version = m.group(1)
        self.assertFalse(version.startswith('v'),
                         f'Unexpected v prefix in version: {version}')

class TestCoreGvisor(TestCore):
    runtime = 'gvisor'
