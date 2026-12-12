# PeerShare

A BitTorrent-style peer-to-peer file sharing system in Python (standard library only).

- A **tracker** (UDP) keeps the list of peers per file and answers `ANNOUNCE` with `PEER_LIST`.
- **Peers** (TCP) are both clients and servers. They exchange `HANDSHAKE`, `BITFIELD`, `INTERESTED`, `REQUEST`, `PIECE`, `HAVE`, and `CHOKE`/`UNCHOKE` messages.
- Files are split into pieces. Every piece is checked against its SHA-1 before it is saved. Bad pieces are discarded and re-requested, and a peer that sends 3 bad pieces is dropped.
- **Rarest-first** piece selection, a bounded number of in-flight requests per peer, and request timeouts.
- **Choke/unchoke**: up to 4 peers that upload the most to us get unchoked, plus one rotating optimistic peer.
- **Resume**: on restart, existing pieces are verified on disk and only missing pieces are downloaded.
- Threads: one accept thread, one reader thread per connection, plus announce, scheduler, and rechoke threads.

## Requirements

Python 3.8 or newer. No third-party packages.

## Usage

Run these on one machine for a quick check, or on several machines on the same LAN.

```bash
# 1. Create metadata for the file to share (256 KB pieces by default)
python -m peershare make movie.bin -o movie.meta.json

# 2. Start the tracker
python -m peershare tracker --port 6969

# 3. Seed (the file already exists)
python -m peershare peer --meta movie.meta.json --file movie.bin --tracker 127.0.0.1:6969 --port 7001

# 4. Download on another machine or in another terminal (the file is created here)
python -m peershare peer --meta movie.meta.json --file got.bin --tracker 127.0.0.1:6969 --port 7002 --exit-when-done
```

Replace `127.0.0.1` with the tracker machine's LAN IP when running on several machines. Add `-v` before the subcommand for debug logs.

## Tests and benchmark

```bash
python -m unittest discover -s tests -v     # 12 tests: metadata, framing, tracker, storage, swarm, resume
python bench.py --size-mb 20 --piece-kb 256 --runs 3   # download time with 1, 2 and 5 leechers
```

Sample run (10 MB, 256 KB pieces, 1 run, localhost):

| Leechers | Time (s) |
|---|---|
| 1 | 0.41 |
| 2 | 0.31 |
| 5 | 0.26 |

Numbers vary by machine. Localhost results mostly show the protocol overhead, not real network speed, so run the benchmark on the lab LAN for your report.

## Project layout

```
peershare/
  protocol.py   message formats (TCP framing, tracker UDP messages)
  metadata.py   pieces, SHA-1 hashes, info hash, metadata file
  storage.py    read/write pieces in the file, resume scan
  tracker.py    UDP tracker
  peer.py       peer: connections, choking, rarest-first scheduling
  localswarm.py one-process seeder + leechers (tests and benchmark)
  __main__.py   command-line interface
tests/test_peershare.py
bench.py
```

## Limitations

- Requests are for whole pieces (no per-block requests), so a piece is the unit of retry.
- No encryption or authentication. Anyone who knows the tracker and the metadata can join the swarm.
- No NAT traversal. Peers must be able to reach each other's listening port, which is fine on one LAN. The DHT extension from the proposal is not implemented.
- The tracker keeps its state in memory only.
