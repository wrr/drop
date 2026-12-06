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

import functools
import os
import select
import termios


class Pty:
    """A pseudoterminal allocated for a test.

    parent is the manager fd (read/write it to drive the terminal).
    child is the subsidiary fd (pass it as a subprocess's stdin,
    stdout and/or stderr).
    """

    def __init__(self, rows=24, cols=80):
        self.parent, self.child = os.openpty()
        # openpty creates a 0x0 terminal.
        termios.tcsetwinsize(self.child, (rows, cols))

    def read(self, timeout=0):
        """Returns the output available on the parent side as a string.

        Waits up to timeout seconds for the first output, the default
        doesn't block.
        """
        chunks = []
        while select.select([self.parent], [], [], timeout)[0]:
            try:
                chunk = os.read(self.parent, 4096)
            except OSError:
                # the child side is closed
                break
            if not chunk:
                break
            chunks.append(chunk)
            # Drain what is already available without waiting.
            timeout = 0
        return b''.join(chunks).decode(errors='replace')

    def close(self):
        for fd in (self.parent, self.child):
            try:
                os.close(fd)
            except OSError:
                pass


def allocate_pty(test_func):
    """Test decorator that allocates a Pty and passes it as a single
    argument to the test, closing it when the test finishes."""
    @functools.wraps(test_func)
    def wrapper(self, *args, **kwargs):
        pty = Pty()
        try:
            return test_func(self, pty, *args, **kwargs)
        finally:
            pty.close()
    return wrapper
