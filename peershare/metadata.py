"""Splitting files into fixed-size pieces and describing them with metadata."""

import hashlib
import json
import math
import os

DEFAULT_PIECE_SIZE = 256 * 1024


def sha1(data: bytes) -> bytes:
    return hashlib.sha1(data).digest()


class Metadata:
    """Describes a shared file: its name, size, piece size and SHA-1 of every piece."""

    def __init__(self, name, length, piece_length, piece_hashes):
        if piece_length <= 0:
            raise ValueError("piece_length must be positive")
        if len(piece_hashes) != math.ceil(length / piece_length):
            raise ValueError("number of piece hashes does not match file length")
        self.name = name
        self.length = length
        self.piece_length = piece_length
        self.piece_hashes = [bytes(h) for h in piece_hashes]

    @property
    def num_pieces(self) -> int:
        return len(self.piece_hashes)

    def _info(self) -> dict:
        return {
            "name": self.name,
            "length": self.length,
            "piece_length": self.piece_length,
            "pieces": [h.hex() for h in self.piece_hashes],
        }

    @property
    def info_hash(self) -> bytes:
        """Identifies the swarm: SHA-1 of the canonical JSON of the info section."""
        canonical = json.dumps(self._info(), sort_keys=True, separators=(",", ":"))
        return sha1(canonical.encode())

    def piece_size(self, index: int) -> int:
        if not 0 <= index < self.num_pieces:
            raise IndexError(f"piece index {index} out of range")
        if index == self.num_pieces - 1:
            return self.length - index * self.piece_length
        return self.piece_length

    def verify_piece(self, index: int, data: bytes) -> bool:
        return len(data) == self.piece_size(index) and sha1(data) == self.piece_hashes[index]

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"info": self._info(), "info_hash": self.info_hash.hex()}, f, indent=2)

    @classmethod
    def load(cls, path: str) -> "Metadata":
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        info = data["info"]
        meta = cls(
            info["name"],
            info["length"],
            info["piece_length"],
            [bytes.fromhex(h) for h in info["pieces"]],
        )
        if meta.info_hash.hex() != data.get("info_hash"):
            raise ValueError("metadata file is corrupted or was edited")
        return meta


def make_metadata(path: str, piece_length: int = DEFAULT_PIECE_SIZE) -> Metadata:
    """Read a file in pieces and build its metadata."""
    hashes = []
    length = 0
    with open(path, "rb") as f:
        while chunk := f.read(piece_length):
            hashes.append(sha1(chunk))
            length += len(chunk)
    return Metadata(os.path.basename(path), length, piece_length, hashes)
