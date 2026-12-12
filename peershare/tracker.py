"""The tracker: remembers which peers are in each swarm and hands out peer lists (UDP)."""

import logging
import random
import socket
import threading
import time

from . import protocol as P

log = logging.getLogger("peershare.tracker")


class Tracker:
    def __init__(self, host="0.0.0.0", port=0, peer_ttl=120.0, max_peers_returned=50):
        self.host = host
        self.port = port
        self.peer_ttl = peer_ttl
        self.max_peers_returned = max_peers_returned
        self._swarms = {}  # info_hash -> {peer_id: (ip, port, last_seen)}
        self._lock = threading.Lock()
        self._sock = None
        self._thread = None
        self._running = False

    def handle_announce(self, info_hash, peer_id, ip, port, now=None):
        """Register a peer and return up to N other live peers in the same swarm."""
        now = time.monotonic() if now is None else now
        with self._lock:
            swarm = self._swarms.setdefault(info_hash, {})
            swarm[peer_id] = (ip, port, now)
            for pid in [p for p, (_, _, seen) in swarm.items() if now - seen > self.peer_ttl]:
                del swarm[pid]
            others = [(ip_, port_) for pid, (ip_, port_, _) in swarm.items() if pid != peer_id]
        random.shuffle(others)
        return others[:self.max_peers_returned]

    def start(self):
        """Bind the UDP socket and serve in a background thread. Returns the bound port."""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        log.info("tracker listening on %s:%d", self.host, self.port)
        return self.port

    def _serve(self):
        while self._running:
            try:
                data, addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                info_hash, peer_id, port = P.decode_announce(data)
            except P.ProtocolError:
                continue
            peers = self.handle_announce(info_hash, peer_id, addr[0], port)
            log.debug("announce from %s:%d -> %d peers", addr[0], port, len(peers))
            self._sock.sendto(P.encode_peer_list(info_hash, peers), addr)

    def stop(self):
        self._running = False
        if self._sock:
            self._sock.close()
        if self._thread:
            self._thread.join(timeout=2)
