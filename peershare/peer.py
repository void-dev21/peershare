"""A peer: uploads pieces to others and downloads the pieces it lacks.

Threading model
  * accept thread           - accepts incoming TCP connections
  * one thread per connection - reads messages from that remote peer
  * announce thread         - talks to the tracker and dials new peers
  * scheduler thread        - requests pieces (rarest-first, bounded pipeline)
  * rechoke thread          - chooses which peers to unchoke (upload slots)

Shared state (have, conns, requested, per-connection counters) is guarded by
Peer._lock. Sockets are never written to while holding _lock, so a slow remote
cannot block the rest of the peer.
"""

import logging
import os
import random
import socket
import threading
import time
from collections import Counter

from . import protocol as P
from .hole_punch import HolePunch
from .nat import discover, release
from .relay import RelayClient
from .storage import Storage

log = logging.getLogger("peershare.peer")

PEER_ID_PREFIX = b"-PS0001-"
BAD_PIECES_BEFORE_BAN = 3


class Connection:
    """State for one TCP connection to a remote peer."""

    def __init__(self, sock, addr, peer_id):
        self.sock = sock
        self.addr = addr
        self.peer_id = peer_id
        self.remote_have = set()
        self.am_choking = True         # we refuse to upload to this peer
        self.peer_choking = True       # this peer refuses to upload to us
        self.am_interested = False     # we want pieces this peer has
        self.peer_interested = False   # this peer wants pieces we have
        self.pending = set()           # pieces requested from this peer, not yet received
        self.bytes_in_window = 0       # bytes received since the last rechoke round
        self.bad_pieces = 0
        self.method = "unknown"       # how this TCP session was opened
        self.closed = False
        self._send_lock = threading.Lock()

    def send(self, data):
        with self._send_lock:
            self.sock.sendall(data)

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class Peer:
    def __init__(self, meta, path, tracker_addr=None, listen_host="0.0.0.0", listen_port=0,
                 max_connections=20, max_unchoked=4, max_pending=5,
                 announce_interval=5.0, rechoke_interval=10.0, request_timeout=20.0,
                 nat_config=None):
        self.meta = meta
        self.storage = Storage(path, meta)
        self.peer_id = PEER_ID_PREFIX + os.urandom(12)
        self.tracker_addr = tracker_addr
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.max_connections = max_connections
        self.max_unchoked = max_unchoked
        self.max_pending = max_pending
        self.announce_interval = announce_interval
        self.rechoke_interval = rechoke_interval
        self.request_timeout = request_timeout

        self.have = set()
        self.conns = {}        # remote peer_id -> Connection
        self.requested = {}    # piece index -> (Connection, time it was requested)
        self.complete = threading.Event()
        self._optimistic = None
        self._lock = threading.Lock()
        self._server = None
        self._running = False
        self.nat_config = nat_config
        self._endpoint = None
        self._udp = None
        self._puncher = None
        self._relay_client = None
        self._relay_lock = threading.Lock()
        self._connecting = set()
        self.bytes_uploaded = 0
        self.bytes_downloaded = 0
        self.sha1_failures = 0
        self.punch_results = {}    # peer_id -> True, False, or None while a punch is in flight
        self.direct_results = {}   # peer_id -> "connected" or "failed"
        self.tracker_observed = None

    # ------------------------------------------------------------ lifecycle

    @property
    def is_complete(self):
        return len(self.have) == self.meta.num_pieces

    def start(self):
        """Resume from disk, open the listening socket and start all threads."""
        self.have = self.storage.scan()
        if self.have:
            log.info("resumed %d/%d verified pieces from disk", len(self.have), self.meta.num_pieces)
        if self.is_complete:
            self.complete.set()
            log.info("SHA-1 verification successful: %s (%d pieces already on disk)",
                     self.meta.name, self.meta.num_pieces)

        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((self.listen_host, self.listen_port))
        self._server.listen(16)
        self.listen_port = self._server.getsockname()[1]

        self._running = True
        self._spawn(self._accept_loop)
        self._spawn(self._schedule_loop)
        self._spawn(self._rechoke_loop)
        if self.tracker_addr:
            self._spawn(self._announce_loop)
        log.info("listening on port %d", self.listen_port)
        return self.listen_port

    def stop(self):
        self._running = False
        if self._server:
            try:
                self._server.close()
            except OSError:
                pass
        with self._lock:
            conns = list(self.conns.values())
        for conn in conns:
            conn.close()
        if self._udp is not None:
            try:
                self._udp.close()
            except OSError:
                pass
        if self._relay_client is not None:
            self._relay_client.close()
        release(self._endpoint)
        self.storage.close()

    def _spawn(self, fn, *args):
        threading.Thread(target=fn, args=args, daemon=True).start()

    # ------------------------------------------------------------ connections

    def _accept_loop(self):
        while self._running:
            try:
                sock, addr = self._server.accept()
            except OSError:
                break
            self._spawn(self._run_connection, sock, addr)

    def _announce_loop(self):
        if self.nat_config is not None:
            self._nat_announce_loop()
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        try:
            while self._running:
                try:
                    sock.sendto(
                        P.encode_announce(self.meta.info_hash, self.peer_id, self.listen_port),
                        self.tracker_addr,
                    )
                    data, _ = sock.recvfrom(4096)
                    for addr in P.decode_peer_list(data):
                        self._maybe_connect(addr)
                except (OSError, P.ProtocolError) as exc:
                    log.debug("tracker announce failed: %s", exc)
                time.sleep(self.announce_interval)
        finally:
            sock.close()

    def _nat_announce_loop(self):
        """Discover endpoints, register them, and try direct TCP, punching, then relay."""
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp.bind((self.listen_host, 0))
        self._endpoint = discover(
            self._udp, self.listen_host, self.listen_port, self.nat_config, self.tracker_addr,
        )
        if self.nat_config.relay_addr:
            self._ensure_relay(self.nat_config.relay_addr)
        self._puncher = HolePunch(
            self._udp, self.peer_id, self.listen_port,
            attempts=self.nat_config.punch_attempts,
            interval=self.nat_config.punch_interval,
        )
        self._udp.settimeout(0.5)
        self._spawn(self._udp_loop)
        while self._running:
            self._send_announce2()
            time.sleep(self.announce_interval)

    def _send_announce2(self):
        ep = self._endpoint
        packet = P.encode_announce2(
            self.meta.info_hash, self.peer_id, ep.local_ip, ep.local_tcp,
            ep.mapped_ip, ep.mapped_tcp, ep.stun_ip, ep.stun_port, ep.mapped_udp, ep.flags,
        )
        try:
            self._udp.sendto(packet, self.tracker_addr)
        except OSError as exc:
            log.info("tracker announce failed: %s", exc)

    def _udp_loop(self):
        while self._running:
            try:
                data, addr = self._udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if self._puncher and self._puncher.handle(data, addr):
                continue
            try:
                self._on_tracker_datagram(data)
            except P.ProtocolError as exc:
                log.info("ignored tracker packet: %s", exc)

    def _on_tracker_datagram(self, data):
        if not data:
            return
        if data[0] == P.PEER_LIST2:
            info_hash, relay, observed, peers = P.decode_peer_list2(data)
            if info_hash != self.meta.info_hash:
                return
            obs_ip, obs_port = observed
            self.tracker_observed = (obs_ip, obs_port)
            log.info("tracker observed public UDP %s:%d", obs_ip, obs_port)
            stun_port = self._endpoint.stun_port if self._endpoint else 0
            if stun_port and obs_port and obs_port != stun_port:
                log.info(
                    "tracker-observed UDP port %d differs from STUN port %d; "
                    "NAT may be symmetric and hole punching may fail",
                    obs_port, stun_port,
                )
            if relay[1] and relay[0] != "0.0.0.0":
                self._ensure_relay(relay)
            for record in peers:
                self._consider(record)
        elif data[0] == P.TRY_CONNECT:
            info_hash, record = P.decode_try_connect(data)
            if info_hash == self.meta.info_hash:
                log.info("tracker asked us to attempt %s", record.peer_id.hex())
                self._consider(record)

    def _ensure_relay(self, addr):
        with self._relay_lock:
            if self._relay_client is not None:
                return
            host, port = addr
            try:
                ip = socket.gethostbyname(host)
            except OSError as exc:
                log.info("relay %s:%s is not usable: %s", host, port, exc)
                return
            if ip == "0.0.0.0":
                log.info("relay %s:%s is not reachable by other peers; ignoring it", host, port)
                return
            client = RelayClient((ip, int(port)), self.meta.info_hash, self.peer_id,
                                 self._on_relay_link)
            self._relay_client = client
        log.info("relay configured at %s:%d", client.addr[0], client.addr[1])
        client.start()
        if not client.registered.wait(2):
            log.info("relay registration has not completed yet; dials will retry")

    def _on_relay_link(self, sock, remote_id):
        log.info("relay activated (incoming) for %s", remote_id.hex())
        self._spawn(self._run_connection, sock, ("relay", self._relay_client.addr[1]), "relay")

    def _consider(self, record):
        if record.peer_id == self.peer_id:
            return
        with self._lock:
            if record.peer_id in self.conns or record.peer_id in self._connecting:
                return
            if len(self.conns) >= self.max_connections:
                return
            self._connecting.add(record.peer_id)
        self._spawn(self._connect_record, record)

    def _connect_record(self, record):
        """Try direct TCP. Hole punching runs beside that and never replaces it."""
        try:
            if self.nat_config.enable_hole_punch and self._puncher is not None:
                self._spawn(self._punch_record, record)
            if self._try_direct(record):
                return
            self._relay_fallback(record)
        finally:
            with self._lock:
                self._connecting.discard(record.peer_id)

    def _tcp_candidates(self, record):
        ordered = []
        seen = set()

        def add(ip, port, kind):
            if not ip or ip == "0.0.0.0" or not port:
                return
            if (ip, port) in seen:
                return
            seen.add((ip, port))
            ordered.append((ip, port, kind))

        if record.flags & P.FLAG_TCP_MAPPED:
            add(record.public_ip, record.public_tcp, "mapped-tcp")
        add(record.local_ip, record.local_tcp, "local")
        add(record.observed_ip, record.local_tcp, "observed-ip-local-port")
        return ordered

    def _try_direct(self, record):
        timeout = self.nat_config.tcp_timeout if self.nat_config else 5
        for ip, port, kind in self._tcp_candidates(record):
            with self._lock:
                if record.peer_id in self.conns:
                    log.info("direct TCP not needed; already connected to %s", record.peer_id.hex())
                    return True
            log.info("direct TCP attempt via %s %s:%d", kind, ip, port)
            try:
                sock = socket.create_connection((ip, port), timeout=timeout)
            except OSError as exc:
                log.info("direct TCP failed via %s %s:%d (%s)", kind, ip, port, exc)
                continue
            log.info("direct TCP connected via %s %s:%d", kind, ip, port)
            if self._run_connection(sock, (ip, port), method=kind):
                return True
            log.info("direct TCP via %s %s:%d closed before the piece session started", kind, ip, port)
        log.info("direct TCP exhausted for %s", record.peer_id.hex())
        with self._lock:
            if self.direct_results.get(record.peer_id) != "connected":
                self.direct_results[record.peer_id] = "failed"
        return False

    def _punch_record(self, record):
        targets = [
            (record.stun_ip, record.stun_udp),
            (record.observed_ip, record.observed_udp),
            (record.public_ip, record.mapped_udp),
        ]
        with self._lock:
            self.punch_results[record.peer_id] = None
        # True only means a UDP datagram came back. It does not open a TCP session.
        ok = self._puncher.attempt(record.peer_id, targets)
        with self._lock:
            self.punch_results[record.peer_id] = bool(ok)

    def _relay_fallback(self, record):
        client = self._relay_client
        if client is None:
            log.info("no relay configured; giving up on %s after direct TCP failed", record.peer_id.hex())
            return
        if self.peer_id > record.peer_id:
            log.info("waiting for %s to open the relay (lower peer id initiates)", record.peer_id.hex())
            return
        log.info("direct TCP failed; activating relay toward %s", record.peer_id.hex())
        for attempt in range(1, 8):
            with self._lock:
                if record.peer_id in self.conns:
                    log.info("relay not needed; %s connected directly while we waited", record.peer_id.hex())
                    return
            sock = client.dial(record.peer_id, timeout=5)
            if sock is not None:
                log.info("relay activated for %s", record.peer_id.hex())
                self._run_connection(sock, ("relay", client.addr[1]), method="relay")
                return
            log.info("relay dial attempt %d/7 to %s failed", attempt, record.peer_id.hex())
            time.sleep(0.4)
        log.info("relay failed for %s; download from this peer will not proceed on this path",
                 record.peer_id.hex())

    def _maybe_connect(self, addr):
        with self._lock:
            if len(self.conns) >= self.max_connections:
                return
            if any(c.addr == addr for c in self.conns.values()):
                return
        self._spawn(self._dial, addr, 5, "observed-ip-local-port")

    def _dial(self, addr, timeout=5, method="unknown"):
        try:
            sock = socket.create_connection(addr, timeout=timeout)
        except OSError:
            return False
        return self._run_connection(sock, addr, method=method)

    def _run_connection(self, sock, addr, method=None):
        """Speak the piece protocol on `sock`. Return True if a session was established."""
        conn = None
        established = False
        try:
            sock.settimeout(10)
            sock.sendall(P.encode_handshake(self.meta.info_hash, self.peer_id))
            msg_type, payload = P.recv_message(sock)
            if msg_type != P.HANDSHAKE:
                raise P.ProtocolError("expected handshake")
            info_hash, remote_id = P.decode_handshake(payload)
            if info_hash != self.meta.info_hash or remote_id == self.peer_id:
                raise P.ProtocolError("wrong swarm, or connected to ourselves")

            conn = Connection(sock, addr, remote_id)
            if method is None:
                method = "relay" if addr and addr[0] == "relay" else "unknown"
            conn.method = method
            with self._lock:
                if remote_id in self.conns or len(self.conns) >= self.max_connections:
                    return False
                self.conns[remote_id] = conn
                if conn.method != "relay":
                    self.direct_results[remote_id] = "connected"
                bitfield = P.msg_bitfield(self.have, self.meta.num_pieces)
            sock.settimeout(None)
            conn.send(bitfield)
            log.info("connected to %s:%d", *addr)
            established = True
            self._read_loop(conn)
        except (OSError, P.ProtocolError) as exc:
            log.debug("connection %s ended: %s", addr, exc)
        finally:
            if conn is not None:
                self._drop(conn)
            else:
                sock.close()
        return established

    def _read_loop(self, conn):
        while self._running and not conn.closed:
            msg_type, payload = P.recv_message(conn.sock)
            self._handle(conn, msg_type, payload)

    def _drop(self, conn):
        conn.close()
        with self._lock:
            self._release_pending(conn)
            if self.conns.get(conn.peer_id) is conn:
                del self.conns[conn.peer_id]

    # ------------------------------------------------------------ message handling

    def _handle(self, conn, msg_type, payload):
        n = self.meta.num_pieces
        if msg_type == P.BITFIELD:
            remote_have = P.decode_bitfield(payload, n)
            with self._lock:
                conn.remote_have = remote_have
            self._sync_interest()
        elif msg_type == P.HAVE:
            index = P.decode_index(payload, n)
            with self._lock:
                conn.remote_have.add(index)
            self._sync_interest()
        elif msg_type == P.INTERESTED:
            with self._lock:
                conn.peer_interested = True
            self._rechoke()
        elif msg_type == P.NOT_INTERESTED:
            with self._lock:
                conn.peer_interested = False
            self._rechoke()
        elif msg_type == P.CHOKE:
            with self._lock:
                conn.peer_choking = True
                self._release_pending(conn)
        elif msg_type == P.UNCHOKE:
            with self._lock:
                conn.peer_choking = False
        elif msg_type == P.REQUEST:
            index = P.decode_index(payload, n)
            with self._lock:
                allowed = not conn.am_choking and index in self.have
            if allowed:
                piece = self.storage.read_piece(index)
                self.bytes_uploaded += len(piece)
                conn.send(P.msg_piece(index, piece))
        elif msg_type == P.PIECE:
            index, data = P.decode_piece(payload, n)
            self._on_piece(conn, index, data)
        else:
            log.debug("ignoring unknown message type %d", msg_type)

    def _on_piece(self, conn, index, data):
        with self._lock:
            if index not in conn.pending:
                return  # unsolicited, or it arrived after the request timed out
            conn.pending.discard(index)
            self._release(index, conn)
            conn.bytes_in_window += len(data)
            if index in self.have:
                return

        if not self.meta.verify_piece(index, data):
            conn.bad_pieces += 1
            self.sha1_failures += 1
            log.warning("piece %d from %s failed its hash check", index, conn.addr)
            if conn.bad_pieces >= BAD_PIECES_BEFORE_BAN:
                log.warning("dropping %s after %d bad pieces", conn.addr, conn.bad_pieces)
                conn.close()
            return

        self.bytes_downloaded += len(data)
        self.storage.write_piece(index, data)
        with self._lock:
            self.have.add(index)
            done = self.is_complete
            targets = list(self.conns.values())
        self._send_pairs([(c, P.msg_have(index)) for c in targets])
        self._sync_interest()
        if done and not self.complete.is_set():
            self.complete.set()
            log.info("download complete: %s", self.meta.name)
            log.info("SHA-1 verification successful: %s", self.meta.name)

    def _release(self, index, conn):
        """Forget that `index` is requested from `conn`. Caller holds _lock."""
        entry = self.requested.get(index)
        if entry and entry[0] is conn:
            del self.requested[index]

    def _release_pending(self, conn):
        """Give back every piece requested from `conn`. Caller holds _lock."""
        for index in list(conn.pending):
            self._release(index, conn)
        conn.pending.clear()

    # ------------------------------------------------------------ interest and requests

    def _sync_interest(self):
        pairs = []
        with self._lock:
            for conn in self.conns.values():
                wanted = bool(conn.remote_have - self.have)
                if wanted != conn.am_interested:
                    conn.am_interested = wanted
                    pairs.append((conn, P.msg_simple(P.INTERESTED if wanted else P.NOT_INTERESTED)))
        self._send_pairs(pairs)

    def _schedule_loop(self):
        while self._running:
            try:
                self._schedule_once()
            except Exception:
                log.exception("scheduler error")
            time.sleep(0.05)

    def _schedule_once(self):
        now = time.monotonic()
        pairs = []
        with self._lock:
            for index, (conn, sent_at) in list(self.requested.items()):
                if conn.closed or now - sent_at > self.request_timeout:
                    self._release(index, conn)
                    conn.pending.discard(index)

            availability = Counter()
            for conn in self.conns.values():
                availability.update(conn.remote_have)

            for conn in self.conns.values():
                if conn.peer_choking or not conn.am_interested:
                    continue
                while len(conn.pending) < self.max_pending:
                    index = self._pick_piece(conn, availability)
                    if index is None:
                        break
                    conn.pending.add(index)
                    self.requested[index] = (conn, now)
                    pairs.append((conn, P.msg_request(index)))
        self._send_pairs(pairs)

    def _pick_piece(self, conn, availability):
        """Rarest-first: among pieces this peer has and we lack, choose the least replicated."""
        candidates = [
            i for i in conn.remote_have
            if i not in self.have and i not in self.requested
        ]
        if not candidates:
            return None
        fewest = min(availability[i] for i in candidates)
        return random.choice([i for i in candidates if availability[i] == fewest])

    # ------------------------------------------------------------ choking

    def _rechoke_loop(self):
        while self._running:
            time.sleep(self.rechoke_interval)
            if not self._running:
                break
            self._rechoke(rotate_optimistic=True)
            with self._lock:
                for conn in self.conns.values():
                    conn.bytes_in_window = 0

    def _rechoke(self, rotate_optimistic=False):
        """Unchoke the best interested peers, plus one rotating 'optimistic' peer."""
        pairs = []
        with self._lock:
            interested = [c for c in self.conns.values() if c.peer_interested]
            interested.sort(key=lambda c: (c.bytes_in_window, random.random()), reverse=True)
            chosen = set(interested[:self.max_unchoked])

            others = [c for c in interested if c not in chosen]
            if rotate_optimistic or self._optimistic not in others:
                self._optimistic = random.choice(others) if others else None
            if self._optimistic is not None:
                chosen.add(self._optimistic)

            for conn in self.conns.values():
                if conn in chosen and conn.am_choking:
                    conn.am_choking = False
                    pairs.append((conn, P.msg_simple(P.UNCHOKE)))
                elif conn not in chosen and not conn.am_choking:
                    conn.am_choking = True
                    pairs.append((conn, P.msg_simple(P.CHOKE)))
        self._send_pairs(pairs)

    # ------------------------------------------------------------ helpers

    @staticmethod
    def _send_pairs(pairs):
        for conn, data in pairs:
            try:
                conn.send(data)
            except OSError:
                conn.close()
