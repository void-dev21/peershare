"""NAT traversal tests.

These cover endpoint discovery, tracker signalling, UDP hole punching, direct
TCP, and relay fallback on this machine. They do not open real home routers.
A punch that succeeds here is a UDP exchange on localhost, and the tests check
that this is not treated as a finished download.
"""

import filecmp
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest

from peershare import protocol as P
from peershare.config import NatConfig, parse_host_port
from peershare.hole_punch import HolePunch
from peershare.metadata import make_metadata
from peershare.nat import (
    build_binding_success,
    control_urls,
    nat_hint,
    natpmp_map,
    parse_binding_response,
    parse_proc_net_route,
    parse_route_print,
    ssdp_search,
    stun_query,
)
from peershare.peer import Peer
from peershare.relay import RelayClient, RelayServer
from peershare.tracker import Tracker

H = b"h" * 20


def quiet_nat(**overrides):
    """Discovery that stays on localhost: no STUN servers and no router calls."""
    cfg = dict(
        stun_servers=(),
        enable_upnp=False,
        enable_natpmp=False,
        enable_hole_punch=True,
        punch_attempts=5,
        punch_interval=0.05,
        tcp_timeout=0.5,
        relay_addr=None,
    )
    cfg.update(overrides)
    return NatConfig(**cfg)


class NoTcp(Peer):
    """Stand-in for a NAT that drops inbound and outbound peer TCP."""

    def _try_direct(self, record):
        from peershare.peer import log
        log.info("direct TCP failed via local %s:%d (no route)", record.local_ip, record.local_tcp)
        if record.observed_ip and record.local_tcp:
            log.info("direct TCP failed via observed-ip-local-port %s:%d (no route)",
                     record.observed_ip, record.local_tcp)
        return False


class ProtocolNatTests(unittest.TestCase):
    def test_extended_announce_and_peer_list_round_trip(self):
        packet = P.encode_announce2(
            H, b"a" * 20, "192.168.1.5", 7001, "203.0.113.8", 7001,
            "203.0.113.8", 54321, 54321, P.FLAG_TCP_MAPPED | P.FLAG_STUN_OK,
        )
        decoded = P.decode_announce2(packet)
        self.assertEqual(decoded[1], b"a" * 20)
        self.assertEqual(decoded[2:6], ("192.168.1.5", 7001, "203.0.113.8", 7001))
        self.assertEqual(decoded[6:9], ("203.0.113.8", 54321, 54321))

        record = P.PeerRecord(
            b"b" * 20, "10.0.0.2", 7002, "198.51.100.9", 9000,
            "198.51.100.9", 40000, "198.51.100.9", 40000, 0, P.FLAG_STUN_OK,
        )
        blob = P.encode_peer_list2(H, "203.0.113.1", 7070, "203.0.113.8", 54321, [record])
        info, relay, observed, peers = P.decode_peer_list2(blob)
        self.assertEqual(info, H)
        self.assertEqual(relay, ("203.0.113.1", 7070))
        self.assertEqual(observed, ("203.0.113.8", 54321))
        self.assertEqual(peers, [record])
        again = P.decode_try_connect(P.encode_try_connect(H, record))
        self.assertEqual(again, (H, record))

    def test_truncated_extended_announce_is_rejected(self):
        with self.assertRaises(P.ProtocolError):
            P.decode_announce2(bytes([P.ANNOUNCE2]) + b"short")
        with self.assertRaises(P.ProtocolError):
            P.decode_peer_list2(bytes([P.PEER_LIST2]) + b"short")


class DiscoveryTests(unittest.TestCase):
    def test_stun_reports_the_mapped_udp_endpoint(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))

        def reply():
            data, addr = server.recvfrom(2048)
            txid = data[8:20]
            server.sendto(build_binding_success(txid, addr[0], addr[1]), addr)

        threading.Thread(target=reply, daemon=True).start()
        try:
            found = stun_query(client, server.getsockname(), 2)
            self.assertEqual(found, ("127.0.0.1", client.getsockname()[1]))
            txid = b"\x11" * 12
            self.assertIsNone(parse_binding_response(b"not stun" + b"\x00" * 20, txid))
        finally:
            client.close()
            server.close()

    def test_nat_hint_does_not_overclaim(self):
        self.assertIn("no STUN", nat_hint("192.168.1.5", []))
        self.assertIn("no NAT", nat_hint("192.168.1.5", [("192.168.1.5", 5000)]))
        stable = nat_hint("192.168.1.5", [("203.0.113.8", 5000), ("203.0.113.8", 5000)])
        self.assertIn("does not prove", stable)
        self.assertNotIn("full-cone", stable.lower().split("does not prove")[0])
        symmetric = nat_hint("192.168.1.5", [("203.0.113.8", 5000), ("203.0.113.8", 5100)])
        self.assertIn("symmetric", symmetric)

    def test_route_parsers(self):
        linux = "Iface Destination Gateway Flags\neth0 00000000 0101A8C0 0003\n"
        self.assertEqual(parse_proc_net_route(linux), "192.168.1.1")
        windows = "0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.20 25\n"
        self.assertEqual(parse_route_print(windows), "10.0.0.1")
        self.assertIsNone(parse_route_print("no default here\n"))

    def test_upnp_control_url_and_absent_devices(self):
        xml = b"""<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
          </service></serviceList></device>
        </root>"""
        self.assertEqual(
            control_urls(xml),
            [("urn:schemas-upnp-org:service:WANIPConnection:1", "/ctl/IPConn")],
        )
        self.assertEqual(ssdp_search(0.2, ("127.0.0.1", 9)), [])
        self.assertIsNone(natpmp_map("127.0.0.1", 12345, "TCP", 0.2))

    def test_parse_host_port(self):
        self.assertEqual(parse_host_port("stun.example.com:3478"), ("stun.example.com", 3478))


class HolePunchTests(unittest.TestCase):
    def test_simultaneous_punch_succeeds_when_udp_can_flow(self):
        a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        a.settimeout(0.1)
        b.settimeout(0.1)
        pa = HolePunch(a, b"a" * 20, 1, attempts=6, interval=0.05)
        pb = HolePunch(b, b"b" * 20, 2, attempts=6, interval=0.05)
        stop = threading.Event()

        def read(sock, puncher):
            while not stop.is_set():
                try:
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                puncher.handle(data, addr)

        threads = [
            threading.Thread(target=read, args=(a, pa), daemon=True),
            threading.Thread(target=read, args=(b, pb), daemon=True),
        ]
        for thread in threads:
            thread.start()
        try:
            results = []

            def run(puncher, peer_id, dest):
                results.append(puncher.attempt(peer_id, [dest]))

            left = threading.Thread(target=run, args=(pa, b"b" * 20, b.getsockname()))
            right = threading.Thread(target=run, args=(pb, b"a" * 20, a.getsockname()))
            left.start()
            right.start()
            left.join(3)
            right.join(3)
            self.assertEqual(results, [True, True])
        finally:
            stop.set()
            a.close()
            b.close()

    def test_punch_fails_when_the_mapped_port_does_not_answer(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        try:
            puncher = HolePunch(sock, b"a" * 20, 1, attempts=3, interval=0.05)
            # Nothing is bound to this port, so no peer can punch back.
            # Port 9 is the discard service if present; use a high closed port.
            ok = puncher.attempt(b"b" * 20, [("127.0.0.1", 1)])
            self.assertFalse(ok)
        finally:
            sock.close()


class TrackerNatTests(unittest.TestCase):
    def test_tracker_keeps_announced_and_observed_endpoints(self):
        tracker = Tracker("127.0.0.1", 0, relay_addr=("127.0.0.1", 7070))
        port = tracker.start()
        a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        a.settimeout(2)
        b.settimeout(2)
        try:
            a.sendto(self._announce(b"a" * 20, 7001), ("127.0.0.1", port))
            data, _ = a.recvfrom(4096)
            _info, relay, observed, peers = P.decode_peer_list2(data)
            self.assertEqual(peers, [])
            self.assertEqual(relay, ("127.0.0.1", 7070))
            self.assertEqual(observed, ("127.0.0.1", a.getsockname()[1]))

            b.sendto(self._announce(b"b" * 20, 7002), ("127.0.0.1", port))
            data_b, _ = b.recvfrom(4096)
            _info, _relay, observed_b, peers_b = P.decode_peer_list2(data_b)
            self.assertEqual(observed_b[0], "127.0.0.1")
            self.assertEqual(len(peers_b), 1)
            remote = peers_b[0]
            self.assertEqual(remote.peer_id, b"a" * 20)
            self.assertEqual(remote.local_ip, "10.1.1.1")
            self.assertEqual(remote.local_tcp, 7001)
            self.assertEqual(remote.public_ip, "203.0.113.8")
            self.assertEqual(remote.public_tcp, 7001)
            self.assertEqual(remote.observed_ip, "127.0.0.1")
            self.assertEqual(remote.observed_udp, a.getsockname()[1])
            self.assertEqual(remote.stun_udp, 54321)

            signal, _ = a.recvfrom(4096)
            info, record = P.decode_try_connect(signal)
            self.assertEqual(info, H)
            self.assertEqual(record.peer_id, b"b" * 20)
            self.assertEqual(record.local_tcp, 7002)
        finally:
            a.close()
            b.close()
            tracker.stop()

    def test_bad_extended_announce_does_not_kill_the_tracker(self):
        tracker = Tracker("127.0.0.1", 0)
        port = tracker.start()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        try:
            sock.sendto(bytes([P.ANNOUNCE2, 1, 2, 3]), ("127.0.0.1", port))
            sock.sendto(P.encode_announce(H, b"x" * 20, 6881), ("127.0.0.1", port))
            data, _ = sock.recvfrom(4096)
            self.assertEqual(P.decode_peer_list(data), [])
        finally:
            sock.close()
            tracker.stop()

    def _announce(self, peer_id, tcp_port):
        return P.encode_announce2(
            H, peer_id, "10.1.1.1", tcp_port, "203.0.113.8", tcp_port,
            "203.0.113.8", 54321, 0, P.FLAG_TCP_MAPPED | P.FLAG_STUN_OK | P.FLAG_PUNCH,
        )


class RelayTests(unittest.TestCase):
    def test_relay_splices_a_byte_stream(self):
        server = RelayServer("127.0.0.1", 0)
        port = server.start()
        addr = ("127.0.0.1", port)
        arrived = threading.Event()
        holder = {}

        def on_link(sock, remote_id):
            holder["sock"] = sock
            holder["remote"] = remote_id
            arrived.set()

        left = RelayClient(addr, H, b"a" * 20, lambda sock, remote: None)
        right = RelayClient(addr, H, b"b" * 20, on_link)
        left.start()
        right.start()
        dialed = None
        try:
            self.assertTrue(left.registered.wait(2))
            self.assertTrue(right.registered.wait(2))
            dialed = left.dial(b"b" * 20, timeout=3)
            self.assertIsNotNone(dialed)
            self.assertTrue(arrived.wait(3))
            self.assertEqual(holder["remote"], b"a" * 20)
            dialed.sendall(b"piece-bytes")
            holder["sock"].settimeout(2)
            self.assertEqual(holder["sock"].recv(32), b"piece-bytes")
        finally:
            for sock in (dialed, holder.get("sock")):
                if sock is not None:
                    sock.close()
            left.close()
            right.close()
            server.stop()


class SwarmNatTests(unittest.TestCase):
    def test_same_lan_downloads_and_verifies_pieces(self):
        elapsed_ok, logs = self._download(quiet_nat(), Peer, Peer, timeout=20)
        self.assertTrue(elapsed_ok[0])
        text = "\n".join(logs)
        self.assertIn("private endpoint", text)
        self.assertIn("direct TCP connected via local", text)
        self.assertIn("download complete", text)
        self.assertIn("STUN not configured", text)

    def test_mapped_public_tcp_is_used_when_the_private_address_is_elsewhere(self):
        def seeder_nat(port_box):
            # Filled after the listen port exists: manual port defaults to it.
            return quiet_nat(
                manual_public_ip="127.0.0.1",
                advertise_local_ip="203.0.113.10",
                enable_hole_punch=False,
            )

        ok, logs = self._download(seeder_nat, NoTcp, Peer, timeout=20, seeder_only_config=True)
        self.assertTrue(ok[0])
        self.assertIn("direct TCP connected via mapped-tcp", "\n".join(logs))
        self.assertIn("using manual public TCP endpoint", "\n".join(logs))

    def test_udp_punch_does_not_complete_a_download(self):
        ok, logs = self._download(
            quiet_nat(relay_addr=None), NoTcp, NoTcp, timeout=1.5, expect_complete=False,
        )
        self.assertFalse(ok[0])
        text = "\n".join(logs)
        self.assertIn("UDP path only", text)
        self.assertIn("no relay configured", text)
        self.assertNotIn("download complete", text)

    def test_relay_carries_a_verified_download_when_direct_tcp_fails(self):
        ok, logs = self._download(quiet_nat(), NoTcp, NoTcp, timeout=20, use_relay=True)
        self.assertTrue(ok[0])
        text = "\n".join(logs)
        self.assertIn("direct TCP failed", text)
        self.assertIn("relay activated", text)
        self.assertIn("download complete", text)

    def _download(self, nat_factory, seeder_cls, leecher_cls, timeout, use_relay=False,
                  expect_complete=True, seeder_only_config=False):
        work = tempfile.mkdtemp(prefix="peershare-nat-")
        relay = None
        peers = []
        logs = []
        tracker = None
        try:
            relay_addr = None
            if use_relay:
                relay = RelayServer("127.0.0.1", 0)
                relay_addr = ("127.0.0.1", relay.start())
            tracker = Tracker("127.0.0.1", 0, relay_addr=relay_addr)
            tracker_addr = ("127.0.0.1", tracker.start())

            src = os.path.join(work, "source.bin")
            payload = os.urandom(80_000)
            with open(src, "wb") as handle:
                handle.write(payload)
            meta = make_metadata(src, 20_000)
            seeder_cfg = nat_factory(None) if seeder_only_config else nat_factory
            leecher_cfg = quiet_nat() if seeder_only_config else nat_factory
            if use_relay:
                seeder_cfg.relay_addr = relay_addr
                leecher_cfg.relay_addr = relay_addr
            seeder = seeder_cls(
                meta, src, tracker_addr, listen_host="127.0.0.1",
                announce_interval=0.3, rechoke_interval=0.2, request_timeout=10,
                nat_config=seeder_cfg,
            )
            dest = os.path.join(work, "got.bin")
            leecher = leecher_cls(
                meta, dest, tracker_addr, listen_host="127.0.0.1",
                announce_interval=0.3, rechoke_interval=0.2, request_timeout=10,
                nat_config=leecher_cfg,
            )
            peers.extend([seeder, leecher])
            with self.assertLogs("peershare", level="INFO") as captured:
                seeder.start()
                # Let the seeder register with the tracker and, if used, the relay.
                time.sleep(0.4)
                leecher.start()
                finished = leecher.complete.wait(timeout)
                if finished and expect_complete:
                    self.assertEqual(leecher.storage.scan(), set(range(meta.num_pieces)))
                    self.assertTrue(filecmp.cmp(src, dest, shallow=False))
                elif expect_complete:
                    finished = False
            logs = captured.output
            return (finished, logs), logs
        finally:
            for peer in peers:
                peer.stop()
            if tracker:
                tracker.stop()
            if relay:
                relay.stop()
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
