"""TCP relay used only after a direct TCP connection has not been established.

The relay is a separate process from the tracker. It splices two TCP sockets.
Bytes after the short setup frames are the existing PeerShare piece protocol,
including SHA-1 checks on each end. The relay does not understand pieces.

Whoever can reach the relay's public address can use it. The relay sees the
plaintext byte stream; this project does not add encryption.
"""

import logging
import os
import socket
import struct
import threading
import time

log = logging.getLogger("peershare.relay")

REGISTER, REGISTERED, DIAL, INCOMING, ACCEPT, FAILED, LINKED = range(1, 8)
_MAX_FRAME = 256 * 1024


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("relay connection closed")
        buf += chunk
    return bytes(buf)


def read_frame(sock):
    (n,) = struct.unpack("!I", _recv_exact(sock, 4))
    if not 1 <= n <= _MAX_FRAME:
        raise ConnectionError(f"bad relay frame length {n}")
    return _recv_exact(sock, n)


def send_frame(sock, body):
    sock.sendall(struct.pack("!I", len(body)) + body)


def _nodelay(sock):
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def _pipe(src, dst, done):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        done.append(True)


class _Session:
    def __init__(self, dialer):
        self.dialer = dialer
        self.accepted = None
        self.ready = threading.Event()
        self.finished = threading.Event()


class RelayServer:
    """Pair peers who register with the same info hash and then splice them."""

    def __init__(self, host="0.0.0.0", port=7070):
        self.host = host
        self.port = port
        self._sock = None
        self._thread = None
        self._running = False
        self._lock = threading.Lock()
        self._controls = {}   # (info_hash, peer_id) -> (socket, send_lock)
        self._sessions = {}   # session id -> _Session

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        log.info("relay listening on %s:%d", self.host, self.port)
        return self.port

    def stop(self):
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        with self._lock:
            controls = list(self._controls.values())
            sessions = list(self._sessions.values())
        for sock, _ in controls:
            try:
                sock.close()
            except OSError:
                pass
        for session in sessions:
            for sock in (session.dialer, session.accepted):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        if self._thread:
            self._thread.join(timeout=2)

    def _accept_loop(self):
        while self._running:
            try:
                sock, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(sock, addr), daemon=True).start()

    def _handle(self, sock, addr):
        _nodelay(sock)
        try:
            frame = read_frame(sock)
        except (OSError, ConnectionError) as exc:
            log.info("relay peer %s dropped before setup: %s", addr, exc)
            sock.close()
            return
        kind = frame[0]
        try:
            if kind == REGISTER:
                self._control(sock, frame)
            elif kind == DIAL:
                self._dial(sock, frame)
            elif kind == ACCEPT:
                self._accept_session(sock, frame)
            else:
                sock.close()
        except (OSError, ConnectionError) as exc:
            log.info("relay session from %s ended: %s", addr, exc)
            try:
                sock.close()
            except OSError:
                pass

    def _control(self, sock, frame):
        if len(frame) != 1 + 20 + 20:
            raise ConnectionError("bad relay register")
        info_hash, peer_id = frame[1:21], frame[21:41]
        key = (info_hash, peer_id)
        send_lock = threading.Lock()
        with self._lock:
            previous = self._controls.get(key)
            self._controls[key] = (sock, send_lock)
        if previous and previous[0] is not sock:
            try:
                previous[0].close()
            except OSError:
                pass
        send_frame(sock, bytes([REGISTERED]))
        log.info("relay registered %s", peer_id.hex())
        try:
            while self._running:
                read_frame(sock)  # the control channel is server-driven; this waits for close
        finally:
            with self._lock:
                if self._controls.get(key, (None,))[0] is sock:
                    del self._controls[key]
            try:
                sock.close()
            except OSError:
                pass

    def _dial(self, sock, frame):
        if len(frame) != 1 + 20 + 20 + 20:
            send_frame(sock, bytes([FAILED]) + b"bad dial")
            sock.close()
            return
        info_hash = frame[1:21]
        source_id = frame[21:41]
        target_id = frame[41:61]
        with self._lock:
            target = self._controls.get((info_hash, target_id))
        if target is None:
            log.info("relay dial %s -> %s failed: target not registered",
                     source_id.hex(), target_id.hex())
            send_frame(sock, bytes([FAILED]) + b"target not registered")
            sock.close()
            return
        session_id = os.urandom(16)
        session = _Session(sock)
        with self._lock:
            self._sessions[session_id] = session
        try:
            with target[1]:
                send_frame(target[0], bytes([INCOMING]) + session_id + source_id)
        except OSError as exc:
            log.info("relay could not signal %s: %s", target_id.hex(), exc)
            send_frame(sock, bytes([FAILED]) + b"target unreachable")
            sock.close()
            with self._lock:
                self._sessions.pop(session_id, None)
            return
        if not session.ready.wait(8):
            log.info("relay dial %s -> %s timed out waiting for accept",
                     source_id.hex(), target_id.hex())
            send_frame(sock, bytes([FAILED]) + b"accept timeout")
            sock.close()
            with self._lock:
                self._sessions.pop(session_id, None)
            session.finished.set()
            return
        self._splice(session, session_id, source_id, target_id)

    def _accept_session(self, sock, frame):
        if len(frame) != 1 + 16:
            sock.close()
            return
        session_id = frame[1:17]
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            send_frame(sock, bytes([FAILED]) + b"unknown session")
            sock.close()
            return
        session.accepted = sock
        session.ready.set()
        session.finished.wait()

    def _splice(self, session, session_id, source_id, target_id):
        left, right = session.dialer, session.accepted
        try:
            try:
                send_frame(left, bytes([LINKED]))
                send_frame(right, bytes([LINKED]))
            except OSError as exc:
                log.info("relay link setup failed: %s", exc)
                for sock in (left, right):
                    try:
                        sock.close()
                    except OSError:
                        pass
                return
            for sock in (left, right):
                try:
                    sock.settimeout(None)
                except OSError:
                    pass
            log.info("relay splicing %s and %s", source_id.hex(), target_id.hex())
            t1 = threading.Thread(target=_pipe, args=(left, right, []), daemon=True)
            t2 = threading.Thread(target=_pipe, args=(right, left, []), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            for sock in (left, right):
                try:
                    sock.close()
                except OSError:
                    pass
            log.info("relay splice finished for %s and %s", source_id.hex(), target_id.hex())
        finally:
            with self._lock:
                self._sessions.pop(session_id, None)
            session.finished.set()


class RelayClient:
    """One peer's control connection, plus dial/accept of spliced data sockets."""

    def __init__(self, addr, info_hash, peer_id, on_link):
        self.addr = addr
        self.info_hash = info_hash
        self.peer_id = peer_id
        self._on_link = on_link
        self._running = False
        self._control = None
        self.registered = threading.Event()

    def start(self):
        self._running = True
        threading.Thread(target=self._control_loop, daemon=True).start()

    def close(self):
        self._running = False
        sock = self._control
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def dial(self, target_id, timeout=8):
        """Open a spliced socket to `target_id`, or return None if the relay cannot."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _nodelay(sock)
        sock.settimeout(timeout)
        try:
            sock.connect(self.addr)
            send_frame(sock, bytes([DIAL]) + self.info_hash + self.peer_id + target_id)
            frame = read_frame(sock)
        except (OSError, ConnectionError) as exc:
            log.info("relay dial to %s failed: %s", target_id.hex(), exc)
            sock.close()
            return None
        if frame[0] != LINKED:
            reason = frame[1:].decode("utf-8", "replace") if len(frame) > 1 else "refused"
            log.info("relay dial to %s refused: %s", target_id.hex(), reason)
            sock.close()
            return None
        sock.settimeout(None)
        return sock

    def _control_loop(self):
        while self._running:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _nodelay(sock)
            sock.settimeout(5)
            try:
                sock.connect(self.addr)
                send_frame(sock, bytes([REGISTER]) + self.info_hash + self.peer_id)
                frame = read_frame(sock)
                if frame[0] != REGISTERED:
                    raise ConnectionError("relay did not accept registration")
                sock.settimeout(None)
                self._control = sock
                self.registered.set()
                log.info("registered with relay %s:%d as %s", self.addr[0], self.addr[1],
                         self.peer_id.hex())
                while self._running:
                    incoming = read_frame(sock)
                    if incoming[0] == INCOMING and len(incoming) == 1 + 16 + 20:
                        session_id = incoming[1:17]
                        from_id = incoming[17:37]
                        threading.Thread(
                            target=self._accept, args=(session_id, from_id), daemon=True,
                        ).start()
            except (OSError, ConnectionError) as exc:
                if self._running:
                    log.info("relay control connection failed: %s", exc)
            finally:
                if self._control is sock:
                    self._control = None
                self.registered.clear()
                try:
                    sock.close()
                except OSError:
                    pass
            if self._running:
                time.sleep(0.5)

    def _accept(self, session_id, from_id):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _nodelay(sock)
        sock.settimeout(8)
        try:
            sock.connect(self.addr)
            send_frame(sock, bytes([ACCEPT]) + session_id)
            frame = read_frame(sock)
            if frame[0] != LINKED:
                raise ConnectionError("relay did not link the incoming session")
            sock.settimeout(None)
        except (OSError, ConnectionError) as exc:
            log.info("relay incoming from %s failed: %s", from_id.hex(), exc)
            sock.close()
            return
        self._on_link(sock, from_id)
