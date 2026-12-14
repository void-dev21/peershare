# PeerShare

A BitTorrent-style peer-to-peer file sharing system in Python (standard library only).

- A **tracker** (UDP) keeps the list of peers per file and answers announces with a peer list.
- **Peers** (TCP) are both clients and servers. They exchange `HANDSHAKE`, `BITFIELD`, `INTERESTED`, `REQUEST`, `PIECE`, `HAVE`, and `CHOKE`/`UNCHOKE` messages. Piece bytes stay on this TCP protocol.
- Files are split into pieces. Every piece is checked against its SHA-1 before it is saved. Bad pieces are discarded and re-requested, and a peer that sends 3 bad pieces is dropped.
- **Rarest-first** piece selection, a bounded number of in-flight requests per peer, and request timeouts.
- **Choke/unchoke**: up to 4 peers that upload the most to us get unchoked, plus one rotating optimistic peer.
- **Resume**: on restart, existing pieces are verified on disk and only missing pieces are downloaded.
- **NAT help** (optional, on by default in the CLI): STUN, UPnP, NAT-PMP, a manual public address, UDP hole punching, and a separate TCP relay when direct TCP does not connect. None of these is guaranteed to work on every network.

Threads: one accept thread, one reader thread per connection, plus announce, scheduler, and rechoke threads. With NAT enabled there is also a UDP socket for announces and hole punching, and a relay control connection when a relay is configured.

## Requirements

Python 3.8 or newer. The tracker and peer use only the standard library. The optional lab web UI needs the packages in `requirements.txt`.

## Local swarm

`--classic` is the original behavior: the peer announces only its TCP port, and the tracker replies with the address it saw. Use this on one machine.

```bash
python -m peershare tracker --port 6969

python -m peershare peer --classic --meta movie.meta.json --file movie.bin --tracker 127.0.0.1:6969 --port 7001

python -m peershare peer --classic --meta movie.meta.json --file got.bin --tracker 127.0.0.1:6969 --port 7002 --exit-when-done
```

Create metadata for another file with:

```bash
python -m peershare make movie.bin -o movie.meta.json
```

Add `-v` before the subcommand for debug logs.

Without `--classic`, a peer also runs STUN, UPnP, and NAT-PMP before the first announce. That can take several seconds when those services do not answer, and UPnP/NAT-PMP will try to add a temporary port mapping on a router that supports them. `--no-stun`, `--no-upnp`, `--no-natpmp`, and `--no-punch` turn the pieces off individually.

## NAT traversal

STUN can report a public UDP address. It does not open a path for file transfer. UDP hole punching sometimes creates a UDP path and sometimes does not (symmetric NAT and many carrier-grade NATs fail). A successful punch does **not** create the TCP connection the piece protocol uses. TCP is attempted directly, and only if that fails is the relay used.

### What each process does

| Process | Role |
|---|---|
| `tracker` | UDP registry. Stores the private endpoints the peer sent and the public UDP address it actually saw. Tells other peers to try a connection (`TRY_CONNECT`). Does not carry file bytes. |
| `relay` | Separate TCP process. Used only after direct TCP fails. Splices two peers so the existing piece protocol, including SHA-1 checks, runs unchanged. |
| `peer` | Discovers endpoints, punches UDP, tries TCP, then asks the relay if TCP did not connect. |

Direct TCP is tried in this order:

1. **Mapped TCP** — UPnP, NAT-PMP, or `--public-ip` / `--public-port`, when the peer says that mapping exists.
2. **Private address** — the address the peer advertised for the LAN (`--local-ip` overrides it).
3. **Observed IP and the peer's local TCP port** — works for a peer that is not behind NAT, and for a port forward that uses that same port. Across an unmapped NAT this attempt fails and is logged.

The lower peer id opens the relay. The other peer accepts. If neither direct TCP nor the relay works, the download does not pretend to succeed.

### Run a reachable tracker and relay

Run these on a machine whose UDP tracker port and TCP relay port are open to the internet (a VPS, or a home machine with those ports forwarded). Use that machine's public IP below.

```bash
python -m peershare relay --host 0.0.0.0 --port 7070

python -m peershare tracker --host 0.0.0.0 --port 6969 --relay PUBLIC_IP:7070
```

`--relay 0.0.0.0` is ignored. Other peers cannot dial it.

### Run a peer on each network

Copy `movie.meta.json` to both computers. The seeder must already have the file.

```bash
python -m peershare peer --meta movie.meta.json --file movie.bin ^
    --tracker PUBLIC_IP:6969 --relay PUBLIC_IP:7070 --port 7001

python -m peershare peer --meta movie.meta.json --file got.bin ^
    --tracker PUBLIC_IP:6969 --relay PUBLIC_IP:7070 --port 7002 --exit-when-done
```

On bash, use `\` instead of `^`.

Useful flags:

| Flag | Meaning |
|---|---|
| `--stun HOST:PORT` | STUN server. Repeat to query more than one. Defaults are `stun.l.google.com:19302` and `stun.cloudflare.com:3478`. Two different mapped ports are logged as a likely symmetric NAT. |
| `--no-stun` | Skip STUN. |
| `--public-ip` / `--public-port` | Use this public TCP endpoint instead of UPnP/NAT-PMP. It is not probed first; a failed dial is logged. If the port is omitted, the local listen port is advertised. |
| `--local-ip` | Private address to advertise to peers on the same LAN. |
| `--no-upnp` / `--no-natpmp` | Do not ask the router for a mapping. A router that does not support them is already skipped. |
| `--no-punch` | Do not send UDP hole punches. |
| `--classic` | No discovery, punching, or relay. |

### Two computers on different internet connections

1. Install Python 3.8+ on the tracker/relay host and on both peers. No `pip install` step.
2. On the public host, allow inbound UDP `6969` and inbound TCP `7070`. Start `relay`, then `tracker` with `--relay PUBLIC_IP:7070`.
3. On the machine that already has the file, run `make` if you do not have a `.meta.json` yet. Copy that metadata file to the other computer. Do not rely on copying the file itself.
4. Start the seeder with `--tracker` and `--relay` set to the public host. In the log, check:
   - `private endpoint` — LAN address and TCP port
   - `STUN ... observed public UDP` or `STUN ... failed`
   - `STUN discovery result` — read this as a hint, not a promise
   - `public TCP endpoint` — only if UPnP, NAT-PMP, or `--public-ip` produced one
   - `UPnP not available` / `NAT-PMP not available` — the router cannot map ports; that is normal
5. Start the downloader the same way, with a different output path and `--exit-when-done`.
6. Each side should log `tracker observed public UDP`. If that port differs from the STUN port, the log says hole punching may fail.
7. Watch `hole punch attempt` and either `hole punch succeeded ... (UDP path only, TCP was not opened)` or `hole punch failed`.
8. Watch `direct TCP attempt` / `direct TCP connected` / `direct TCP failed`. A punch success does not skip these.
9. If every direct attempt fails, one peer logs `activating relay` and then `relay activated`. The other may log `relay activated (incoming)`.
10. `download complete` means every piece was stored. Each piece was accepted only after its SHA-1 matched. If you never see that line, the file is not complete.

If both peers are behind symmetric or otherwise restrictive NATs, expect the punch to fail and the relay to carry the file. If the relay is not reachable either, the peers log that they are giving up. They will not report a connection that was not established.

## How the NAT path is wired

```
peer A                         tracker                         peer B
  |  ANNOUNCE2 (local, STUN,     |                               |
  |   mapped TCP/UDP)            |                               |
  |----------------------------->|  source IP:port of the UDP    |
  |                              |  packet is stored as observed |
  |  PEER_LIST2 (B's endpoints,  |                               |
  |   relay address, A's         |                               |
  |   observed UDP port)         |                               |
  |<-----------------------------|<----------- ANNOUNCE2 --------|
  |                              |---------- TRY_CONNECT ------->|
  |                                                            |
  |-- TCP to B's mapped or private address, if one is reachable
  |-- UDP punches to B's STUN port, observed port, and mapped UDP port
  |-- if TCP never connects, TCP to the relay, which splices A and B
```

`ANNOUNCE` / `PEER_LIST` are unchanged for `--classic` peers. `ANNOUNCE2` does not include an IP the peer claims is public as the only address: the tracker always records the UDP source address itself. The peer also sends STUN and router-mapped addresses, which can disagree with that source address. Peers punch all of them and log the differences.

Modules:

```
peershare/
  protocol.py     TCP framing, classic tracker messages, ANNOUNCE2 / PEER_LIST2 / TRY_CONNECT
  metadata.py     pieces, SHA-1, info hash
  storage.py      read/write pieces, resume scan
  tracker.py      UDP tracker (classic and extended announces)
  peer.py         connections, choking, rarest-first; calls the NAT layer when configured
  nat.py          STUN, UPnP IGD, NAT-PMP, manual endpoint
  hole_punch.py   simultaneous UDP punches
  relay.py        TCP relay and client
  config.py       NatConfig and host:port parsing
  localswarm.py   one-process seeder + leechers (classic path, used by tests and bench.py)
  web/            FastAPI lab UI (optional)
  __main__.py     CLI
tests/test_peershare.py    metadata, framing, tracker, storage, swarm, resume
tests/test_nat.py          STUN, hints, punching, tracker endpoints, relay, fallback download
bench.py
```

## Tests and benchmark

```bash
python -m unittest discover -s tests -v
python bench.py --size-mb 20 --piece-kb 256 --runs 3
```

The original tests cover metadata, framing, the classic tracker, storage, a local swarm, and resume. The NAT tests add STUN parsing against a local responder, NAT classification wording, a real localhost UDP punch, a punch that times out, tracker observed-versus-announced addresses, a relay byte splice, a same-LAN download, a mapped-TCP download, a case where UDP punch must not count as a finished file, and a full download through the relay when direct TCP is blocked. Piece checks are the existing SHA-1 verification.

Automated tests do not place two peers behind different home routers. That has to be done with the steps above. Localhost success does not mean a symmetric NAT will work.

Sample benchmark (10 MB, 256 KB pieces, 1 run, localhost, classic swarm):

| Leechers | Time (s) |
|---|---|
| 1 | 0.41 |
| 2 | 0.31 |
| 5 | 0.26 |

Numbers vary by machine. Localhost results mostly show the protocol overhead, not real network speed.

## Web UI

The UI is a local control panel for this machine's peers. It does not replace the CLI. Install the extra packages, then open the page:

```bash
pip install -r requirements.txt
python -m peershare web --host 127.0.0.1 --port 8080
```

Open http://127.0.0.1:8080/

1. Start the local tracker (and the local relay first, if you want the tracker to advertise it). For a tracker or relay on another machine, type that `host:port` instead of starting one here.
2. Leave **LAN only** checked for a same-machine or same-LAN demo. Uncheck it to run STUN and UDP hole punching. Check UPnP or NAT-PMP only when you want this machine to ask the router for a port mapping.
3. **Share file** uploads a file and seeds it. The transfer card has a metadata link. Give that `.meta.json` to the downloader.
4. **Download file** takes that metadata and a file name. The bytes are written under `peershare-ui-data/downloads/` on the computer running the UI. The card also has a link that sends the file to the browser.
5. **Stop** ends that peer. Transfers stay on screen so the final status is still visible.
6. **Run connection test** discovers local endpoints and, when NAT discovery is enabled, queries STUN and the router. It also checks whether the tracker answers and whether the relay port accepts TCP. Hole punching and direct TCP need a second peer, so the test says they were not attempted instead of marking them successful. A relay port that accepts TCP is **Inactive** until a transfer is actually spliced through it. **Active** means a piece session is using the relay.

The page keeps a WebSocket open and refreshes progress, peers, NAT fields, and logs from the engine. UDP hole punching and direct TCP are separate rows. The engine does not assign Full Cone, Restricted, or Symmetric labels beyond the STUN hint already printed in the log.

`python -m peershare tracker`, `relay`, and `peer` still work as before. Use those when each peer should be its own process. Run the web UI on each computer for a two-machine demo, with both pointed at the same tracker.

## Limitations

- Requests are for whole pieces (no per-block requests), so a piece is the unit of retry.
- No encryption or authentication. Anyone who knows the tracker and the metadata can join the swarm. The relay sees the plaintext piece stream.
- IPv4 only.
- The tracker keeps its state in memory only.
- STUN, UPnP, NAT-PMP, and UDP hole punching are best-effort. A STUN result is not connectivity. Hole punching often fails for symmetric NAT, and some NATs block peer UDP entirely.
- UDP hole punching does not establish the TCP piece channel. TCP simultaneous open is not implemented; it is not reliable on consumer NATs.
- Direct TCP works for peers that can reach each other: same LAN, a public TCP port, or a router mapping (UPnP, NAT-PMP, or a manual forward that matches the advertised port). Otherwise the relay has to be reachable by both peers.
- The relay is not the tracker. If you do not run one, or peers cannot connect to it, a failed direct attempt stays failed.
- Tracker `TRY_CONNECT` is sent to the UDP address the tracker saw. A symmetric NAT may not deliver that packet. Those peers still learn about each other on their next announce.
- The DHT extension from the original proposal is not implemented.
- The lab web UI starts peers inside the FastAPI process. It is a demo console, not a production tracker. Files it seeds or downloads live under `peershare-ui-data/`. The connection test does not invent a second peer, so hole punching and direct TCP stay "Not attempted" until a real transfer is running.
