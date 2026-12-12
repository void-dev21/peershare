"""Run one seeder and several leechers in a single process on localhost.

Used by the tests and the benchmark. Real deployments run `python -m peershare`
on each machine instead.
"""

import filecmp
import os
import shutil
import tempfile
import time

from .metadata import make_metadata
from .peer import Peer
from .tracker import Tracker

FAST = dict(announce_interval=0.5, rechoke_interval=1.0, request_timeout=10.0)


def run_swarm(size_bytes, n_leechers, piece_length, timeout=120):
    """Seed a random file and download it with `n_leechers` peers.

    Returns (seconds from starting the leechers until all finished, files_match).
    """
    workdir = tempfile.mkdtemp(prefix="peershare-")
    tracker = Tracker("127.0.0.1", 0)
    tracker_addr = ("127.0.0.1", tracker.start())
    peers = []
    try:
        src = os.path.join(workdir, "source.bin")
        with open(src, "wb") as f:
            f.write(os.urandom(size_bytes))
        meta = make_metadata(src, piece_length)

        seeder = Peer(meta, src, tracker_addr, listen_host="127.0.0.1", **FAST)
        seeder.start()
        peers.append(seeder)

        leechers = []
        for k in range(n_leechers):
            path = os.path.join(workdir, f"leecher{k}.bin")
            leechers.append(Peer(meta, path, tracker_addr, listen_host="127.0.0.1", **FAST))
        peers.extend(leechers)

        start = time.monotonic()
        for leecher in leechers:
            leecher.start()
        finished = all(leecher.complete.wait(timeout) for leecher in leechers)
        elapsed = time.monotonic() - start

        match = finished and all(
            filecmp.cmp(src, leecher.storage.path, shallow=False) for leecher in leechers
        )
        return elapsed, match
    finally:
        for peer in peers:
            peer.stop()
        tracker.stop()
        shutil.rmtree(workdir, ignore_errors=True)
