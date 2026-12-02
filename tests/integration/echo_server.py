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

"""A server that echoes back received messages."""

import socketserver
import threading


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.echo.add_client(self.client_address)
        while data := self.request.recv(4096):
            self.request.sendall(data)


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.echo.add_client(self.client_address)
        sock.sendto(data, self.client_address)


class _TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self, echo, server_address, handler_class):
        self.echo = echo
        super().__init__(server_address, handler_class)


class _UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self, echo, server_address, handler_class):
        self.echo = echo
        super().__init__(server_address, handler_class)


class EchoServer:
    """An echo server for networking tests.

    Use as a context manager:

        with EchoServer('198.51.100.1') as echo:
            ... connect to echo.port ...
        self.assertEqual(1, len(echo.clients))
    """

    def __init__(self, listen_ip, listen_port=0, proto='tcp'):
        """listen_port 0 lets the OS pick a port. proto is 'tcp' or
        'udp'.
        """
        if proto not in ('tcp', 'udp'):
            raise ValueError(f'unsupported protocol {proto!r}')
        self._addr = (listen_ip, listen_port)
        self._proto = proto
        self._lock = threading.Lock()
        self._clients = []
        self._server = None
        self._thread = None

    def __enter__(self):
        """Starts the server. Returns when the address is bound, ready to
        receive requests.
        """
        if self._proto == 'tcp':
            self._server = _TCPServer(self, self._addr, _TCPHandler)
        else:
            self._server = _UDPServer(self, self._addr, _UDPHandler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            # How often the select loop checks for shutdown.
            kwargs={'poll_interval': 0.05})
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._thread.join()
        # Waits for the handler threads, so it blocks while a client
        # keeps its connection open.
        self._server.server_close()

    @property
    def port(self):
        return self._server.server_address[1]

    @property
    def clients(self):
        """(ip, port) of each accepted TCP connection or received UDP
        datagram, in the arrival order.
        """
        with self._lock:
            return list(self._clients)

    def add_client(self, client_address):
        with self._lock:
            self._clients.append(client_address)
