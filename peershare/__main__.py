"""Command-line interface.

    python -m peershare make FILE -o FILE.meta.json
    python -m peershare tracker --port 6969
    python -m peershare peer --meta FILE.meta.json --file PATH --tracker HOST:6969
"""

import argparse
import logging
import sys
import time

from .metadata import DEFAULT_PIECE_SIZE, Metadata, make_metadata
from .peer import Peer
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

    peer = sub.add_parser("peer", help="seed a file, or download it if it is missing")
    peer.add_argument("--meta", required=True, help="metadata file made with `make`")
    peer.add_argument("--file", required=True,
                      help="the file to seed from, or where to save the download")
    peer.add_argument("--tracker", required=True, metavar="HOST:PORT")
    peer.add_argument("--host", default="0.0.0.0", help="address to listen on")
    peer.add_argument("--port", type=int, default=0, help="TCP port to listen on (0 = any)")
    peer.add_argument("--exit-when-done", action="store_true",
                      help="stop after downloading instead of continuing to seed")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")

    if args.cmd == "make":
        meta = make_metadata(args.file, args.piece_size)
        meta.save(args.output)
        print(f"wrote {args.output}: {meta.num_pieces} pieces of {meta.piece_length} bytes")
        return 0

    if args.cmd == "tracker":
        tracker = Tracker(args.host, args.port)
        tracker.start()
        print(f"tracker running on port {tracker.port} (Ctrl+C to stop)")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            tracker.stop()
        return 0

    host, port = args.tracker.rsplit(":", 1)
    meta = Metadata.load(args.meta)
    node = Peer(meta, args.file, (host, int(port)), listen_host=args.host, listen_port=args.port)
    node.start()
    try:
        while not (node.complete.is_set() and args.exit_when_done):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        node.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
