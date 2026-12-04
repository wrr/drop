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

import ipaddress
import socketserver
import struct
import threading

TYPE_A = 1
CLASS_IN = 1
RCODE_NXDOMAIN = 3


def _parse_question(query):
    """Returns (domain, qtype, question bytes) of the first question."""
    pos = 12
    labels = []
    while length := query[pos]:
        labels.append(query[pos + 1:pos + 1 + length].decode('ascii'))
        pos += 1 + length
    pos += 1
    qtype, _ = struct.unpack('!HH', query[pos:pos + 4])
    return '.'.join(labels).lower(), qtype, query[12:pos + 4]


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        dns = self.server.dns
        dns.add_query()
        query_id, query_flags = struct.unpack('!HH', query[:4])
        domain, qtype, question = _parse_question(query)

        ips = dns.domain_to_ips.get(domain)
        answers = []
        rcode = 0
        if ips is None:
            rcode = RCODE_NXDOMAIN
        elif qtype == TYPE_A:
            answers = ips
        # Otherwise no records of the type: NOERROR without answers.

        # QR (response), RD copied from the query, RA (recursion
        # available).
        flags = 0x8000 | (query_flags & 0x0100) | 0x0080 | rcode
        reply = struct.pack('!HHHHHH', query_id, flags, 1, len(answers), 0, 0)
        reply += question
        for ip in answers:
            # 0xc00c points to the domain name in the question.
            reply += struct.pack('!HHHIH', 0xc00c, TYPE_A, CLASS_IN, 60, 4)
            reply += ipaddress.IPv4Address(ip).packed
        sock.sendto(reply, self.client_address)


class _UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self, dns, server_address, handler_class):
        self.dns = dns
        super().__init__(server_address, handler_class)


class DnsServer:
    """A DNS server for firewall tests.

    Answers A queries for the given domains, and NXDOMAIN for all
    others. Use as a context manager:

        with DnsServer({'example.com': ['198.51.100.1']}) as dns:
            ... query dns.address ...
        self.assertEqual(1, dns.queries)
    """

    def __init__(self, domain_to_ips):
        """domain_to_ips maps lowercase domains, without the trailing
        dot, to lists of IPv4 addresses.
        """
        self.domain_to_ips = domain_to_ips
        self._lock = threading.Lock()
        self._queries = 0
        self._server = None
        self._thread = None

    def __enter__(self):
        self._server = _UDPServer(self, ('127.0.0.1', 0), _UDPHandler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            # How often the select loop checks for shutdown.
            kwargs={'poll_interval': 0.05})
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._thread.join()
        self._server.server_close()

    @property
    def address(self):
        """host:port, as expected by DROP_TEST_FIREWALL_UPSTREAM_DNS."""
        host, port = self._server.server_address
        return f'{host}:{port}'

    @property
    def queries(self):
        with self._lock:
            return self._queries

    def add_query(self):
        with self._lock:
            self._queries += 1
