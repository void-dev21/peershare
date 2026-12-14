"""The tracker: remembers which peers are in each swarm and hands out peer lists (UDP)."""

import logging
import random
import socket
import threading
import time

from . import protocol as P

log = logging.getLogger("peershare.tracker")


def _resolve_relay(relay_addr):
    """Turn a configured relay into an IPv4 address peers can dial, or None."""
    if not relay_addr:
        return None
    host, port = relay_addr
    try:
        ip = socket.gethostbyname(host)
    except OSError as exc:
        log.info("relay %s:%s will not be advertised: %s", host, port, exc)
        return None
    if ip == "0.0.0.0":
        log.info("relay %s:%s is not a reachable address; it will not be advertised", host, port)
        return None
    log.info("tracker will advertise relay %s:%d", ip, port)
    return ip, int(port)


class Tracker:
    def __init__(self, host="0.0.0.0", port=0, peer_ttl=120.0, max_peers_returned=50,
                 relay_addr=None):
        self.host = host
        self.port = port
        self.peer_ttl = peer_ttl
        self.max_peers_returned = max_peers_returned
        self.relay_addr = _resolve_relay(relay_addr)
        self._swarms = {}  # info_hash -> {peer_id: (ip, port, last_seen)}
        self._ext = {}     # info_hash -> {peer_id: (PeerRecord, last_seen)}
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

    def handle_announce_ext(self, info_hash, peer_id, local_ip, local_tcp, public_ip, public_tcp,
                            stun_ip, stun_udp, mapped_udp, flags, observed_ip, observed_udp,
                            now=None):
        """Store the endpoints from ANNOUNCE2 plus the UDP source address we saw.

        The classic swarm table is updated too, with the observed IP and the
        peer's local TCP port, so an old ANNOUNCE client still gets a peer list.
        Returns (record, other records, udp addresses to notify) .
        """
        now = time.monotonic() if now is None else now
        record = P.PeerRecord(
            peer_id, local_ip, local_tcp, public_ip, public_tcp,
            observed_ip, observed_udp, stun_ip, stun_udp, mapped_udp, flags,
        )
        with self._lock:
            ext = self._ext.setdefault(info_hash, {})
            is_new = peer_id not in ext
            swarm = self._swarms.setdefault(info_hash, {})
            swarm[peer_id] = (observed_ip, local_tcp, now)
            ext[peer_id] = (record, now)
            self._expire_locked(info_hash, now)
            others = [rec for pid, (rec, _seen) in self._ext.get(info_hash, {}).items()
                      if pid != peer_id]
            notify = [(rec.observed_ip, rec.observed_udp) for rec in others] if is_new else []
        others = others[:self.max_peers_returned]
        log.info(
            "registered %s private %s:%d public %s:%d stun %s:%d observed %s:%d "
            "mapped_udp %d flags %d (%d other peers)",
            peer_id.hex(), local_ip, local_tcp, public_ip, public_tcp,
            stun_ip, stun_udp, observed_ip, observed_udp, mapped_udp, flags, len(others),
        )
        return record, others, notify

    def _expire_locked(self, info_hash, now):
        swarm = self._swarms.get(info_hash, {})
        ext = self._ext.get(info_hash, {})
        stale = [pid for pid, (_ip, _port, seen) in swarm.items() if now - seen > self.peer_ttl]
        stale += [pid for pid, (_rec, seen) in ext.items()
                  if now - seen > self.peer_ttl and pid not in stale]
        for pid in stale:
            swarm.pop(pid, None)
            ext.pop(pid, None)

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
            if not data:
                continue
            try:
                if data[0] == P.ANNOUNCE2:
                    self._serve_announce2(data, addr)
                    continue
                info_hash, peer_id, port = P.decode_announce(data)
            except P.ProtocolError:
                continue
            except OSError:
                continue
            peers = self.handle_announce(info_hash, peer_id, addr[0], port)
            log.debug("announce from %s:%d -> %d peers", addr[0], port, len(peers))
            try:
                self._sock.sendto(P.encode_peer_list(info_hash, peers), addr)
            except OSError:
                continue

    def _serve_announce2(self, data, addr):
        (info_hash, peer_id, local_ip, local_tcp, public_ip, public_tcp,
         stun_ip, stun_udp, mapped_udp, flags) = P.decode_announce2(data)
        record, others, notify = self.handle_announce_ext(
            info_hash, peer_id, local_ip, local_tcp, public_ip, public_tcp,
            stun_ip, stun_udp, mapped_udp, flags, addr[0], addr[1],
        )
        relay_ip, relay_port = self.relay_addr or ("0.0.0.0", 0)
        reply = P.encode_peer_list2(info_hash, relay_ip, relay_port, addr[0], addr[1], others)
        self._sock.sendto(reply, addr)
        if not notify:
            return
        note = P.encode_try_connect(info_hash, record)
        sent = 0
        for ip, port in notify:
            if not port or ip == "0.0.0.0":
                continue
            try:
                self._sock.sendto(note, (ip, port))
                sent += 1
            except OSError as exc:
                log.info("could not signal %s:%d to try a connection: %s", ip, port, exc)
        log.info("signalled %d peer(s) to attempt a connection to %s", sent, peer_id.hex())

    def stop(self):
        self._running = False
        if self._sock:
            self._sock.close()
        if self._thread:
            self._thread.join(timeout=2)
