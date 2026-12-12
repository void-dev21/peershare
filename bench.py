"""Download-time benchmark: 1, 2 and 5 leechers on localhost.

    python bench.py --size-mb 20 --piece-kb 256 --runs 3
"""

import argparse
import statistics

from peershare.localswarm import run_swarm


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-mb", type=float, default=20)
    parser.add_argument("--piece-kb", type=int, default=256)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    size = int(args.size_mb * 1024 * 1024)
    piece = args.piece_kb * 1024
    print(f"file {args.size_mb} MB, piece {args.piece_kb} KB, {args.runs} run(s) each\n")
    print(f"{'leechers':>8} {'mean s':>8} {'min s':>8} {'max s':>8} {'all ok':>7}")
    for n in (1, 2, 5):
        times, all_ok = [], True
        for _ in range(args.runs):
            elapsed, ok = run_swarm(size, n, piece)
            times.append(elapsed)
            all_ok = all_ok and ok
        print(f"{n:>8} {statistics.mean(times):>8.2f} {min(times):>8.2f} "
              f"{max(times):>8.2f} {str(all_ok):>7}")


if __name__ == "__main__":
    main()
