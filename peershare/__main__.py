"""Command-line interface.

    python -m peershare make FILE -o FILE.meta.json
    python -m peershare tracker --port 6969 --relay HOST:7070
    python -m peershare relay --port 7070
    python -m peershare peer --meta FILE.meta.json --file PATH --tracker HOST:6969
"""

import argparse
import logging
import sys
import time

from .config import NatConfig, parse_host_port
from .metadata import DEFAULT_PIECE_SIZE, Metadata, make_metadata
from .peer import Peer
from .relay import RelayServer
from .tracker import Tracker


def main(argv=None):
    parser = argparse.ArgumentParser(prog="peershare", description="Peer-to-peer file sharing")
    parser.add_argument("-v", "--verbose", action="store_true", help="show debug logs")
    sub = parser.add_subparsers(dest="cmd", required=True)

    make = sub.add_parser("make", help="create a metadata file for a file to share")
    make.add_argument("file")
    make.add_argument("-o", "--output", required=True)
    make.add_argument("--piece-size", type=int, default=DEFAULT_PIECE_SIZE, help="bytes per piece")

    tracker = sub.add_parser("tracker", help="run the tracker")
    tracker.add_argument("--host", default="0.0.0.0")
    tracker.add_argument("--port", type=int, default=6969)
    tracker.add_argument("--relay", default=None, metavar="HOST:PORT",
                         help="relay address to advertise; the tracker does not carry file bytes")

    relay = sub.add_parser("relay", help="run the TCP relay used when direct connections fail")
    relay.add_argument("--host", default="0.0.0.0")
    relay.add_argument("--port", type=int, default=7070)

    web = sub.add_parser("web", help="run the lab web UI")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8080)
    web.add_argument("--data-dir", default="peershare-ui-data")

    peer = sub.add_parser("peer", help="seed a file, or download it if it is missing")
    peer.add_argument("--meta", required=True, help="metadata file made with `make`")
    peer.add_argument("--file", required=True,
                      help="the file to seed from, or where to save the download")
    peer.add_argument("--tracker", required=True, metavar="HOST:PORT")
    peer.add_argument("--host", default="0.0.0.0", help="address to listen on")
    peer.add_argument("--port", type=int, default=0, help="TCP port to listen on (0 = any)")
    peer.add_argument("--exit-when-done", action="store_true",
                      help="stop after downloading instead of continuing to seed")
    peer.add_argument("--stun", action="append", default=None, metavar="HOST:PORT",
                      help="STUN server (repeatable). Default: Google and Cloudflare")
    peer.add_argument("--no-stun", action="store_true", help="do not query STUN")
    peer.add_argument("--relay", default=None, metavar="HOST:PORT",
                      help="relay to use if direct TCP fails")
    peer.add_argument("--public-ip", default=None, help="manual public IPv4 address")
    peer.add_argument("--public-port", type=int, default=None,
                      help="manual external TCP port (defaults to the listen port)")
    peer.add_argument("--local-ip", default=None, help="private address to advertise to LAN peers")
    peer.add_argument("--no-upnp", action="store_true")
    peer.add_argument("--no-natpmp", action="store_true")
    peer.add_argument("--no-punch", action="store_true", help="do not try UDP hole punching")
    peer.add_argument("--classic", action="store_true",
                      help="original LAN behavior: no STUN, mapping, punching, or relay")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")

    if args.cmd == "make":
        meta = make_metadata(args.file, args.piece_size)
        meta.save(args.output)
        print(f"wrote {args.output}: {meta.num_pieces} pieces of {meta.piece_length} bytes")
        return 0

    if args.cmd == "tracker":
        relay_addr = parse_host_port(args.relay) if args.relay else None
        tracker = Tracker(args.host, args.port, relay_addr=relay_addr)
        tracker.start()
        print(f"tracker running on port {tracker.port} (Ctrl+C to stop)")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            tracker.stop()
        return 0

    if args.cmd == "relay":
        server = RelayServer(args.host, args.port)
        server.start()
        print(f"relay running on port {server.port} (Ctrl+C to stop)")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            server.stop()
        return 0

    if args.cmd == "web":
        from .web.server import main as web_main
        return web_main(["--host", args.host, "--port", str(args.port), "--data-dir", args.data_dir])

    host, port = args.tracker.rsplit(":", 1)
    meta = Metadata.load(args.meta)
    nat = None if args.classic else _nat_config(args)
    node = Peer(meta, args.file, (host, int(port)), listen_host=args.host, listen_port=args.port,
                nat_config=nat)
    node.start()
    try:
        while not (node.complete.is_set() and args.exit_when_done):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        node.stop()
    return 0


def _nat_config(args):
    if args.no_stun:
        servers = ()
    elif args.stun:
        servers = tuple(parse_host_port(item) for item in args.stun)
    else:
        servers = (("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478))
    relay = parse_host_port(args.relay) if args.relay else None
    return NatConfig(
        stun_servers=servers,
        enable_upnp=not args.no_upnp,
        enable_natpmp=not args.no_natpmp,
        enable_hole_punch=not args.no_punch,
        manual_public_ip=args.public_ip,
        manual_public_port=args.public_port,
        advertise_local_ip=args.local_ip,
        relay_addr=relay,
    )


if __name__ == "__main__":
    sys.exit(main())
