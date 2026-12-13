"""Private destination fixture for manual acceptance scripts.

From 0.155.0 Relay refuses client-chosen loopback and other reserved
destinations even with allow_private_destinations; RFC 1918 destinations stay
allowed. Scripts therefore bind their echo targets on a private address that
on_loopback() places temporarily on lo, and prove with a LoopbackCanary that
the binary under test refuses a loopback destination before measuring.
NameStub gives domain-name cases a rule-level resolver for two test names.
"""
import argparse
import contextlib
import ipaddress
import os
import signal
import socket
import struct
import subprocess
import threading

PRIVATE_NETWORKS = [ipaddress.ip_network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
# Under ".test", not ".invalid": resolvers answer ".invalid" themselves
# (RFC 6761; Relay's hickory resolver sends no query for it).
PRIVATE_NAME = 'private-echo.relay-test.test'
LOOPBACK_NAME = 'loopback-echo.relay-test.test'


def private_address(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise argparse.ArgumentTypeError(f'{value!r} is not an IPv4 address') from None
    if not any(address in network for network in PRIVATE_NETWORKS):
        raise argparse.ArgumentTypeError(f'{value} is not inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16')
    return str(address)


def add_argument(parser):
    parser.add_argument('--private-address', type=private_address, required=True,
                        help='RFC 1918 IPv4 address used as the destination, e.g. 10.255.77.1; '
                             'added to lo (sudo -n) for the run if not already assigned')


def _ip(*args, privileged=False):
    command = ['ip', *args]
    if privileged and os.geteuid() != 0:
        command = ['sudo', '-n', *command]
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f'private-address: cannot run {" ".join(command)}: {error}') from None


def _assigned(address, *device):
    shown = _ip('-o', '-4', 'addr', 'show', *device)
    if shown.returncode:
        raise SystemExit(f'private-address: ip addr show failed: {shown.stderr.strip()}')
    return any(f'inet {address}/' in line for line in shown.stdout.splitlines())


def _round_trip(address):
    """Returns None when UDP and TCP on the address both echo, else the failure."""
    payload = b'relay private-address probe'
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            server.bind((address, 0)); server.settimeout(2); client.settimeout(2)
            client.sendto(payload, server.getsockname())
            data, peer = server.recvfrom(64)
            server.sendto(data, peer)
            if client.recvfrom(64) != (payload, server.getsockname()):
                return 'UDP reply differs'
    except OSError as error:
        return f'UDP: {error}'
    try:
        with socket.socket() as listener:
            listener.bind((address, 0)); listener.listen(1); listener.settimeout(2)
            with socket.create_connection(listener.getsockname(), timeout=2) as client:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(2)
                    client.sendall(payload)
                    connection.sendall(connection.recv(64))
                    if client.recv(64) != payload:
                        return 'TCP reply differs'
    except OSError as error:
        return f'TCP: {error}'
    return None


def _terminate(signum, _frame):
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def on_loopback(address):
    """Ensures address is local on lo for the block; removes it only if added here."""
    previous = signal.signal(signal.SIGTERM, _terminate)
    existed = None
    try:
        existed = _assigned(address)
        if not existed:
            added = _ip('addr', 'add', f'{address}/32', 'dev', 'lo', privileged=True)
            if added.returncode:
                raise SystemExit(f'private-address: cannot add {address}/32 to lo '
                                 f'(needs root or passwordless sudo): {added.stderr.strip()}')
        route = _ip('route', 'get', address)
        if route.returncode or not route.stdout.startswith('local'):
            raise SystemExit(f'private-address: ip route get {address} does not report a local route, '
                             f'refusing to send traffic: {(route.stdout or route.stderr).strip()}')
        failure = _round_trip(address)
        if failure:
            raise SystemExit(f'private-address: round trip on {address} failed: {failure}')
        yield address
    finally:
        try:
            # Decided by state, not by a flag, so a signal during "ip addr add"
            # cannot leave the address behind. Signals are ignored while removing.
            if existed is False and _assigned(address, 'dev', 'lo'):
                interrupt = signal.signal(signal.SIGINT, signal.SIG_IGN)
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                try:
                    removed = _ip('addr', 'del', f'{address}/32', 'dev', 'lo', privileged=True)
                finally:
                    signal.signal(signal.SIGINT, interrupt if interrupt is not None else signal.SIG_DFL)
                if removed.returncode:
                    raise SystemExit(f'private-address: could not remove {address}/32 from lo, run '
                                     f'"sudo ip addr del {address}/32 dev lo": {removed.stderr.strip()}')
        finally:
            signal.signal(signal.SIGTERM, previous if previous is not None else signal.SIG_DFL)


def _bind_pair(host, port):
    """A TCP and a UDP socket bound on host and the same port (any if 0)."""
    for _ in range(20):
        tcp = socket.socket(); udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp.bind((host, port)); udp.bind((host, tcp.getsockname()[1]))
            tcp.listen(16)
            return tcp, udp, tcp.getsockname()[1]
        except OSError:
            tcp.close(); udp.close()
            if port:
                raise
    raise RuntimeError(f'no free TCP+UDP port on {host}')


class LoopbackCanary:
    """UDP and TCP echo listeners on 127.0.0.1:port that record every arrival."""

    def __init__(self, port=0):
        self.tcp, self.udp, self.port = _bind_pair('127.0.0.1', port)
        self.arrivals = []
        self.changed = threading.Condition()
        threading.Thread(target=self._accept, daemon=True).start()
        threading.Thread(target=self._receive, daemon=True).start()

    def _record(self, kind, peer):
        with self.changed:
            self.arrivals.append(f'{kind} from {peer[0]}:{peer[1]}')
            self.changed.notify_all()

    def _accept(self):
        while True:
            try:
                connection, peer = self.tcp.accept()
            except OSError:
                return
            self._record('tcp', peer)
            threading.Thread(target=self._echo, args=(connection,), daemon=True).start()

    @staticmethod
    def _echo(connection):
        with connection:
            try:
                while data := connection.recv(65536):
                    connection.sendall(data)
            except OSError:
                pass

    def _receive(self):
        while True:
            try:
                data, peer = self.udp.recvfrom(65535)
            except OSError:
                return
            if peer is None:  # woken by close()
                return
            self._record('udp', peer)
            try:
                self.udp.sendto(data, peer)
            except OSError:
                pass

    def mark(self):
        """The number of arrivals so far, for received(since=...) of one check."""
        with self.changed:
            return len(self.arrivals)

    def received(self, settle=.5, since=0):
        """Arrivals after the first `since`, waiting up to settle seconds for
        one; pass since=mark() taken before a check to judge only that check."""
        with self.changed:
            self.changed.wait_for(lambda: len(self.arrivals) > since, settle)
            return self.arrivals[since:]

    def close(self):
        for sock in (self.tcp, self.udp):
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


class NameStub:
    """DNS responder on address (UDP, and TCP length-prefixed, one ephemeral
    port) for a rule's dns_cache. A queries get PRIVATE_NAME -> address and
    LOOPBACK_NAME -> 127.0.0.1 with TTL 0, so every lookup reaches the stub;
    other types of those names get an empty NOERROR answer and any other
    name NXDOMAIN. Names match case-insensitively and the question is echoed
    as sent (0x20); EDNS and other records after the question are ignored,
    and so are malformed messages. queries records (lowercase name, type)."""

    def __init__(self, address):
        self.records = {PRIVATE_NAME: socket.inet_aton(address), LOOPBACK_NAME: socket.inet_aton('127.0.0.1')}
        self.tcp, self.udp, self.port = _bind_pair(address, 0)
        self.server = f'{address}:{self.port}'
        self.queries = []
        threading.Thread(target=self._accept, daemon=True).start()
        threading.Thread(target=self._receive, daemon=True).start()

    def answer(self, query):
        """The response message for one query message, or None to ignore it."""
        if len(query) < 12:
            return None
        ident, flags, questions = struct.unpack('>HHH', query[:6])
        if flags & 0xf800 or questions != 1:  # a response, not a standard query, or not one question
            return None
        labels, offset = [], 12
        while (length := query[offset] if offset < len(query) else -1) != 0:
            if not 0 < length <= 63 or offset + 1 + length > len(query):  # no compression in a question
                return None
            labels.append(query[offset + 1:offset + 1 + length]); offset += 1 + length
        offset += 1
        if offset - 12 > 255 or offset + 4 > len(query):
            return None
        kind, klass = struct.unpack('>HH', query[offset:offset + 4])
        if klass != 1 or not all(label.isascii() for label in labels):
            return None
        name = b'.'.join(labels).decode().lower()
        self.queries.append((name, {1: 'A', 28: 'AAAA'}.get(kind, str(kind))))
        record = self.records.get(name)
        answer = b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 0, 4) + record if record and kind == 1 else b''
        flags = 0x8400 | flags & 0x0100 | (0 if record else 3)  # QR AA, RD copied, NOERROR or NXDOMAIN
        return struct.pack('>HHHHHH', ident, flags, 1, 1 if answer else 0, 0, 0) + query[12:offset + 4] + answer

    def count(self, name, kind='A'):
        return self.queries.count((name, kind))

    def summary(self):
        return {'server': self.server, 'names': {name: socket.inet_ntoa(ip) for name, ip in self.records.items()},
                'queries': {f'{name} {kind}': self.queries.count((name, kind)) for name, kind in sorted(set(self.queries))}}

    def _receive(self):
        while True:
            try:
                query, peer = self.udp.recvfrom(65535)
            except OSError:
                return
            if peer is None:  # woken by close()
                return
            if reply := self.answer(query):
                with contextlib.suppress(OSError):
                    self.udp.sendto(reply, peer)

    def _accept(self):
        while True:
            try:
                connection, _ = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        def read(size):
            data = b''
            while len(data) < size and (block := connection.recv(size - len(data))):
                data += block
            return data if len(data) == size else None
        with connection, contextlib.suppress(OSError):
            connection.settimeout(10)
            while (header := read(2)) and (query := read(struct.unpack('>H', header)[0])):
                if not (reply := self.answer(query)):
                    return
                connection.sendall(struct.pack('>H', len(reply)) + reply)

    def close(self):
        for sock in (self.tcp, self.udp):
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def verdict(request, control, refused, received):
    """One Strict self-check record. control: the same path delivered a request
    to the private address just before; refused: the loopback request was
    refused or got no reply; received: what reached the canary."""
    return {'request': request, 'private_control_delivered': bool(control),
            'loopback_refused_or_no_reply': bool(refused), 'canary_received': list(received),
            'passed': bool(control) and bool(refused) and not received}


def require(records, binary):
    """Exits non-zero unless every self-check record passed."""
    delivered = [r['request'] for r in records if r['canary_received'] or not r['loopback_refused_or_no_reply']]
    if delivered:
        raise SystemExit(f'Strict self-check FAILED for {binary}: loopback request delivered ({"; ".join(delivered)}). '
                         'This binary does not enforce the 0.155.0 destination rule '
                         '(it is pre-0.155.0 or a relaxed test build).')
    inconclusive = [r['request'] for r in records if not r['passed']]
    if inconclusive:
        raise SystemExit(f'Strict self-check inconclusive for {binary}: the private control request failed '
                         f'({"; ".join(inconclusive)}), so a loopback refusal proves nothing.')
