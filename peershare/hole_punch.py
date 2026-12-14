"""Coordinated UDP hole punching.

Both peers send datagrams at each other's mapped UDP endpoints for a short
time. Receiving a datagram means a UDP path exists in that direction.

A successful punch does not open a TCP socket and does not mean file pieces
can flow. Symmetric NATs and UDP-blocked networks fail this on purpose.
"""

import logging
import struct
import threading
import time

log = logging.getLogger("peershare.punch")

PUNCH_PREFIX = b"PS-PUNCH1"


def encode_punch(peer_id, tcp_port):
    return PUNCH_PREFIX + peer_id + struct.pack("!H", tcp_port)


def decode_punch(data):
    need = len(PUNCH_PREFIX) + 20 + 2
    if len(data) != need or not data.startswith(PUNCH_PREFIX):
        return None
    off = len(PUNCH_PREFIX)
    peer_id = data[off:off + 20]
    (port,) = struct.unpack("!H", data[off + 20:off + 22])
    return peer_id, port


class HolePunch:
    """Sends punches on a shared UDP socket and records punches that come back."""

    def __init__(self, sock, peer_id, tcp_port, attempts=8, interval=0.25):
        self.sock = sock
        self.peer_id = peer_id
        self.tcp_port = tcp_port
        self.attempts = attempts
        self.interval = interval
        self._packet = encode_punch(peer_id, tcp_port)
        self._heard = {}
        self._replied = set()
        self._lock = threading.Lock()

    def handle(self, data, addr):
        """Return True if `data` was a punch packet (and has been consumed)."""
        parsed = decode_punch(data)
        if parsed is None:
            return False
        remote_id, remote_tcp = parsed
        with self._lock:
            self._heard[remote_id] = (addr, time.monotonic(), remote_tcp)
            first = remote_id not in self._replied
            if first:
                self._replied.add(remote_id)
        log.info(
            "hole punch received from %s at %s:%d (UDP only; this does not establish TCP)",
            remote_id.hex(), addr[0], addr[1],
        )
        if first:
            try:
                self.sock.sendto(self._packet, addr)
            except OSError as exc:
                log.info("hole punch reply to %s:%d failed: %s", addr[0], addr[1], exc)
        return True

    def heard(self, peer_id):
        with self._lock:
            return peer_id in self._heard

    def attempt(self, peer_id, targets):
        """Send punches to `targets` and report whether one came back from `peer_id`.

        Returns False on timeout. That is a failed punch, not a connection.
        """
        usable = []
        seen = set()
        for ip, port in targets:
            if not ip or ip == "0.0.0.0" or not port:
                continue
            if (ip, port) in seen:
                continue
            seen.add((ip, port))
            usable.append((ip, port))
        if not usable:
            log.info("hole punch skipped for %s: no UDP endpoint", peer_id.hex())
            return False

        for i in range(1, self.attempts + 1):
            if self.heard(peer_id):
                log.info("hole punch succeeded with %s after %d attempt(s) "
                         "(UDP path only, TCP was not opened)", peer_id.hex(), i)
                return True
            for ip, port in usable:
                log.info("hole punch attempt %d/%d -> %s:%d for %s",
                         i, self.attempts, ip, port, peer_id.hex())
                try:
                    self.sock.sendto(self._packet, (ip, port))
                except OSError as exc:
                    log.info("hole punch send to %s:%d failed: %s", ip, port, exc)
            time.sleep(self.interval)

        ok = self.heard(peer_id)
        if ok:
            log.info("hole punch succeeded with %s (UDP path only, TCP was not opened)",
                     peer_id.hex())
        else:
            log.info("hole punch failed for %s after %d attempt(s); no return packet",
                     peer_id.hex(), self.attempts)
        return ok
