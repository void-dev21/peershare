import json
import os
import shutil
import socket
import tempfile
import unittest

from peershare import protocol as P
from peershare.localswarm import FAST, run_swarm
from peershare.metadata import Metadata, make_metadata
from peershare.peer import Peer
from peershare.storage import Storage
from peershare.tracker import Tracker


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def _write(self, data):
        path = os.path.join(self.dir, "f.bin")
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_pieces_and_last_piece_size(self):
        data = os.urandom(1000)
        meta = make_metadata(self._write(data), piece_length=300)
        self.assertEqual(meta.num_pieces, 4)
        self.assertEqual(meta.piece_size(0), 300)
        self.assertEqual(meta.piece_size(3), 100)
        self.assertTrue(meta.verify_piece(0, data[:300]))
        self.assertFalse(meta.verify_piece(0, data[1:301]))

    def test_save_and_load_round_trip(self):
        meta = make_metadata(self._write(os.urandom(5000)), piece_length=1024)
        path = os.path.join(self.dir, "x.meta.json")
        meta.save(path)
        loaded = Metadata.load(path)
        self.assertEqual(loaded.info_hash, meta.info_hash)
        self.assertEqual(loaded.piece_hashes, meta.piece_hashes)

    def test_edited_metadata_is_rejected(self):
        meta = make_metadata(self._write(os.urandom(2000)), piece_length=500)
        path = os.path.join(self.dir, "x.meta.json")
        meta.save(path)
        with open(path) as f:
            data = json.load(f)
        data["info"]["pieces"][0] = "00" * 20
        with open(path, "w") as f:
            json.dump(data, f)
        with self.assertRaises(ValueError):
            Metadata.load(path)


class StorageTests(unittest.TestCase):
    def test_scan_finds_only_valid_pieces(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "f.bin")
            with open(path, "wb") as f:
                f.write(os.urandom(1000))
            meta = make_metadata(path, piece_length=300)
            with open(path, "r+b") as f:
                f.seek(300)
                f.write(b"\x00" * 300)  # corrupt piece 1
            storage = Storage(path, meta)
            self.assertEqual(storage.scan(), {0, 2, 3})
            storage.close()
        finally:
            shutil.rmtree(d)


class ProtocolTests(unittest.TestCase):
    def test_framing_round_trip(self):
        a, b = socket.socketpair()
        try:
            a.sendall(P.encode(P.PIECE, b"hello"))
            self.assertEqual(P.recv_message(b), (P.PIECE, b"hello"))
        finally:
            a.close()
            b.close()

    def test_bitfield_round_trip(self):
        have = {0, 3, 7, 8, 9}
        message = P.msg_bitfield(have, 10)
        self.assertEqual(P.decode_bitfield(message[5:], 10), have)

    def test_bad_handshake_rejected(self):
        with self.assertRaises(P.ProtocolError):
            P.decode_handshake(b"x" * 40)

    def test_tracker_messages_round_trip(self):
        info_hash = b"h" * 20
        peers = [("10.0.0.1", 6881), ("192.168.1.7", 7000)]
        self.assertEqual(P.decode_peer_list(P.encode_peer_list(info_hash, peers)), peers)
        self.assertEqual(
            P.decode_announce(P.encode_announce(info_hash, b"p" * 20, 6881)),
            (info_hash, b"p" * 20, 6881),
        )


class TrackerTests(unittest.TestCase):
    def test_returns_other_peers_and_expires_stale_ones(self):
        tracker = Tracker("127.0.0.1", 0, peer_ttl=100)
        h = b"h" * 20
        self.assertEqual(tracker.handle_announce(h, b"a" * 20, "10.0.0.1", 1000, now=0), [])
        self.assertEqual(tracker.handle_announce(h, b"b" * 20, "10.0.0.2", 2000, now=50),
                         [("10.0.0.1", 1000)])
        # "a" was last seen at t=0, more than 100 seconds ago, so it has expired
        self.assertEqual(tracker.handle_announce(h, b"c" * 20, "10.0.0.3", 3000, now=120),
                         [("10.0.0.2", 2000)])

    def test_udp_round_trip(self):
        tracker = Tracker("127.0.0.1", 0)
        port = tracker.start()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        try:
            sock.sendto(P.encode_announce(b"h" * 20, b"x" * 20, 6881), ("127.0.0.1", port))
            data, _ = sock.recvfrom(4096)
            self.assertEqual(P.decode_peer_list(data), [])
        finally:
            sock.close()
            tracker.stop()


class SwarmTests(unittest.TestCase):
    def test_leechers_download_identical_file(self):
        for n in (1, 2, 3):
            with self.subTest(leechers=n):
                elapsed, ok = run_swarm(1024 * 1024, n, 64 * 1024, timeout=60)
                self.assertTrue(ok, f"{n} leecher(s) did not get an identical file")

    def test_resume_keeps_verified_pieces(self):
        d = tempfile.mkdtemp()
        try:
            src = os.path.join(d, "src.bin")
            with open(src, "wb") as f:
                f.write(os.urandom(1024 * 1024))
            meta = make_metadata(src, 64 * 1024)

            partial = os.path.join(d, "partial.bin")
            with open(src, "rb") as f:
                data = f.read()
            with open(partial, "wb") as f:
                f.write(data[:512 * 1024] + b"\x00" * 512 * 1024)  # second half missing

            peer = Peer(meta, partial, None, listen_host="127.0.0.1", **FAST)
            peer.start()
            try:
                self.assertEqual(peer.have, set(range(8)))
            finally:
                peer.stop()
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
