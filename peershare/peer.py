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
                 announce_interval=5.0, rechoke_interval=10.0, request_timeout=20.0):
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

    def _maybe_connect(self, addr):
        with self._lock:
            if len(self.conns) >= self.max_connections:
                return
            if any(c.addr == addr for c in self.conns.values()):
                return
        self._spawn(self._dial, addr)

    def _dial(self, addr):
        try:
            sock = socket.create_connection(addr, timeout=5)
        except OSError:
            return
        self._run_connection(sock, addr)

    def _run_connection(self, sock, addr):
        conn = None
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
            with self._lock:
                if remote_id in self.conns or len(self.conns) >= self.max_connections:
                    return
                self.conns[remote_id] = conn
                bitfield = P.msg_bitfield(self.have, self.meta.num_pieces)
            sock.settimeout(None)
            conn.send(bitfield)
            log.info("connected to %s:%d", *addr)
            self._read_loop(conn)
        except (OSError, P.ProtocolError) as exc:
            log.debug("connection %s ended: %s", addr, exc)
        finally:
            if conn is not None:
                self._drop(conn)
            else:
                sock.close()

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
                conn.send(P.msg_piece(index, self.storage.read_piece(index)))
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
            log.warning("piece %d from %s failed its hash check", index, conn.addr)
            if conn.bad_pieces >= BAD_PIECES_BEFORE_BAN:
                log.warning("dropping %s after %d bad pieces", conn.addr, conn.bad_pieces)
                conn.close()
            return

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
