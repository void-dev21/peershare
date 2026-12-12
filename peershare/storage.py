"""Reading and writing pieces inside a single file on disk."""

import os
import threading


class Storage:
    """Holds the file a peer downloads into or seeds from."""

    def __init__(self, path, meta):
        self.path = path
        self.meta = meta
        self._lock = threading.Lock()
        mode = "r+b" if os.path.exists(path) else "w+b"
        self._file = open(path, mode)
        if os.path.getsize(path) < meta.length:
            self._file.truncate(meta.length)  # pre-allocate so pieces can be written anywhere

    def read_piece(self, index):
        with self._lock:
            self._file.seek(index * self.meta.piece_length)
            return self._file.read(self.meta.piece_size(index))

    def write_piece(self, index, data):
        with self._lock:
            self._file.seek(index * self.meta.piece_length)
            self._file.write(data)
            self._file.flush()

    def scan(self):
        """Return the indices of pieces already on disk that pass their hash check (resume)."""
        return {
            i for i in range(self.meta.num_pieces)
            if self.meta.verify_piece(i, self.read_piece(i))
        }

    def close(self):
        with self._lock:
            self._file.close()
