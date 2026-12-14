"""Owns the tracker, relay, and peer objects started from the lab UI."""

import hashlib
import logging
import os
import shutil
import socket
import threading
import time
import uuid
from collections import deque

from .. import protocol as P
from ..config import NatConfig, parse_host_port
from ..metadata import make_metadata, Metadata
from ..nat import discover, release
from ..peer import Peer
from ..relay import RelayServer
from ..tracker import Tracker
from .status import endpoint_view, nat_view, peer_rows, sha1_status, verified_bytes

log = logging.getLogger("peershare.web")

PROBE_INFO_HASH = hashlib.sha1(b"peershare-ui-probe").digest()


class WebError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class LogBuffer(logging.Handler):
    def __init__(self, limit=300):
        super().__init__(level=logging.INFO)
        self.entries = deque(maxlen=limit)
        self._lock = threading.Lock()

    def emit(self, record):
        entry = {
            "time": record.created,
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        with self._lock:
            self.entries.append(entry)

    def snapshot(self):
        with self._lock:
            return list(self.entries)


class Transfer:
    def __init__(self, transfer_id, role, peer, file_path, meta_path):
        self.id = transfer_id
        self.role = role
        self.peer = peer
        self.file_path = file_path
        self.meta_path = meta_path
        self.stopped = False
        self.error = None
        self._prev_down = 0
        self._prev_up = 0
        self._prev_t = time.monotonic()
        self.down_speed = 0.0
        self.up_speed = 0.0

    def sample_speed(self):
        now = time.monotonic()
        dt = now - self._prev_t
        if dt < 0.05:
            return
        self.down_speed = max(0.0, (self.peer.bytes_downloaded - self._prev_down) / dt)
        self.up_speed = max(0.0, (self.peer.bytes_uploaded - self._prev_up) / dt)
        self._prev_down = self.peer.bytes_downloaded
        self._prev_up = self.peer.bytes_uploaded
        self._prev_t = now


class Manager:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        os.makedirs(os.path.join(data_dir, "shares"), exist_ok=True)
        os.makedirs(os.path.join(data_dir, "downloads"), exist_ok=True)
        os.makedirs(os.path.join(data_dir, "meta"), exist_ok=True)
        self.logs = LogBuffer()
        self._lock = threading.Lock()
        self.tracker = None
        self.relay = None
        self.transfers = {}
        self.last_test = None
        self.settings = {
            "tracker": "127.0.0.1:6969",
            "relay": "",
            "listen_host": "0.0.0.0",
            "classic": True,
            "stun": True,
            "upnp": False,
            "natpmp": False,
            "punch": True,
            "stun_servers": "stun.l.google.com:19302, stun.cloudflare.com:3478",
            "stun_timeout": 2.0,
        }

    def shutdown(self):
        with self._lock:
            transfers = list(self.transfers.values())
            tracker = self.tracker
            relay = self.relay
            self.tracker = None
            self.relay = None
        for transfer in transfers:
            self._stop_peer(transfer)
        if tracker is not None:
            tracker.stop()
        if relay is not None:
            relay.stop()

    def update_settings(self, body):
        with self._lock:
            for key in self.settings:
                if key in body:
                    self.settings[key] = body[key]
            self.settings["classic"] = bool(self.settings["classic"])
            self.settings["stun"] = bool(self.settings["stun"])
            self.settings["upnp"] = bool(self.settings["upnp"])
            self.settings["natpmp"] = bool(self.settings["natpmp"])
            self.settings["punch"] = bool(self.settings["punch"])
            try:
                self.settings["stun_timeout"] = float(self.settings["stun_timeout"])
            except (TypeError, ValueError) as exc:
                raise WebError("stun_timeout must be a number") from exc
            tracker = (self.settings["tracker"] or "").strip()
            relay = (self.settings["relay"] or "").strip()
            try:
                if tracker:
                    parse_host_port(tracker)
                if relay:
                    parse_host_port(relay)
            except (ValueError, OSError) as exc:
                raise WebError(str(exc)) from exc
            if self.settings["listen_host"] not in ("0.0.0.0", "127.0.0.1"):
                host = self.settings["listen_host"]
                try:
                    socket.inet_aton(host)
                except OSError as exc:
                    raise WebError(f"listen host is not an IPv4 address: {host}") from exc
            saved = dict(self.settings)
        log.info("UI settings saved (classic=%s, tracker=%s)", saved["classic"], saved["tracker"] or "unset")
        return saved

    def start_tracker(self, port=0, host="0.0.0.0"):
        with self._lock:
            if self.tracker is not None:
                raise WebError("tracker is already running", 409)
            relay_addr = None
            relay = (self.settings["relay"] or "").strip()
            if relay:
                relay_addr = parse_host_port(relay)
            tracker = Tracker(host, int(port), relay_addr=relay_addr)
            bound = tracker.start()
            self.tracker = tracker
            self.settings["tracker"] = f"127.0.0.1:{bound}"
        log.info("tracker connected on 127.0.0.1:%d", bound)
        return {"running": True, "host": host, "port": bound, "address": f"127.0.0.1:{bound}"}

    def stop_tracker(self):
        with self._lock:
            tracker = self.tracker
            self.tracker = None
        if tracker is None:
            raise WebError("tracker is not running", 409)
        tracker.stop()
        log.info("tracker stopped")
        return {"running": False}

    def start_relay(self, port=0, host="0.0.0.0"):
        with self._lock:
            if self.relay is not None:
                raise WebError("relay is already running", 409)
            relay = RelayServer(host, int(port))
            bound = relay.start()
            self.relay = relay
            if not (self.settings["relay"] or "").strip():
                self.settings["relay"] = f"127.0.0.1:{bound}"
        log.info("relay listening on 127.0.0.1:%d", bound)
        return {"running": True, "host": host, "port": bound, "address": f"127.0.0.1:{bound}"}

    def stop_relay(self):
        with self._lock:
            relay = self.relay
            self.relay = None
        if relay is None:
            raise WebError("relay is not running", 409)
        relay.stop()
        log.info("relay stopped")
        return {"running": False}

    def share_file(self, filename, source_path):
        tracker_addr = self._require_tracker()
        meta = make_metadata(source_path)
        meta_path = os.path.join(self.data_dir, "meta", f"{uuid.uuid4().hex}.meta.json")
        meta.save(meta_path)
        peer = self._make_peer(meta, source_path, tracker_addr)
        peer.start()
        transfer = Transfer(uuid.uuid4().hex[:12], "seeder", peer, source_path, meta_path)
        with self._lock:
            self.transfers[transfer.id] = transfer
        log.info("file transfer started: seeding %s (%d bytes)", meta.name, meta.length)
        return self.transfer_view(transfer)

    def start_download(self, meta_path, destination_name):
        tracker_addr = self._require_tracker()
        dest = self._destination(destination_name)
        try:
            meta = Metadata.load(meta_path)
        except (OSError, ValueError, KeyError) as exc:
            raise WebError(f"metadata could not be read: {exc}") from exc
        peer = self._make_peer(meta, dest, tracker_addr)
        peer.start()
        transfer = Transfer(uuid.uuid4().hex[:12], "downloader", peer, dest, meta_path)
        with self._lock:
            self.transfers[transfer.id] = transfer
        log.info("file transfer started: downloading %s (%d bytes) to %s",
                 meta.name, meta.length, dest)
        return self.transfer_view(transfer)

    def stop_transfer(self, transfer_id):
        with self._lock:
            transfer = self.transfers.get(transfer_id)
        if transfer is None:
            raise WebError("no such transfer", 404)
        self._stop_peer(transfer)
        log.info("transfer %s stopped", transfer_id)
        return self.transfer_view(transfer)

    def run_connection_test(self):
        """Run discovery and reachability checks. Does not invent a second peer."""
        config = self._nat_config()
        tracker_text = (self.settings["tracker"] or "").strip()
        relay_text = (self.settings["relay"] or "").strip()
        result = {
            "classic": config is None,
            "local": None,
            "stun": "Not attempted",
            "port_mapping": "Not attempted",
            "udp_hole_punch": "Not attempted",
            "direct_tcp": "Not attempted",
            "relay": "Unavailable",
            "tracker": "Not attempted",
            "hint": None,
            "details": [],
            "separation_note": (
                "A successful UDP hole punch does not establish the TCP connection "
                "used to transfer pieces."
            ),
        }
        if config is None:
            result["details"].append(
                "LAN-only mode is on, so STUN, router mapping, and hole punching were not attempted."
            )
        else:
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            endpoint = None
            try:
                tcp_sock.bind((self.settings["listen_host"], 0))
                tcp_sock.listen(1)
                tcp_port = tcp_sock.getsockname()[1]
                udp_sock.bind((self.settings["listen_host"], 0))
                toward = parse_host_port(tracker_text) if tracker_text else ("127.0.0.1", 9)
                log.info("connection test: discovering local and public endpoints")
                endpoint = discover(udp_sock, self.settings["listen_host"], tcp_port, config, toward)
                result["local"] = {
                    "private_ip": endpoint.local_ip if endpoint.local_ip != "0.0.0.0" else None,
                    "local_tcp_port": tcp_port,
                    "local_udp_port": udp_sock.getsockname()[1],
                    "public_ip": None if endpoint.stun_ip in (None, "0.0.0.0") else endpoint.stun_ip,
                    "stun": None if not endpoint.stun_port else {
                        "ip": endpoint.stun_ip, "port": endpoint.stun_port,
                    },
                    "mapped_tcp_port": endpoint.mapped_tcp or None,
                    "mapped_udp_port": endpoint.mapped_udp or None,
                }
                if endpoint.flags & P.FLAG_STUN_OK:
                    result["stun"] = "Successful"
                    log.info("connection test: STUN discovery successful")
                elif config.stun_servers:
                    result["stun"] = "Failed"
                    log.info("connection test: STUN discovery failed")
                else:
                    result["stun"] = "Not attempted"
                if not config.enable_upnp and not config.enable_natpmp:
                    result["port_mapping"] = "Not attempted"
                elif endpoint.method in ("upnp", "natpmp"):
                    result["port_mapping"] = "Available"
                    log.info("connection test: router mapping available via %s", endpoint.method)
                else:
                    result["port_mapping"] = "Failed"
                    log.info("connection test: router port mapping failed")
                result["hint"] = endpoint.hint
            except OSError as exc:
                result["details"].append(f"Endpoint discovery could not bind a socket: {exc}")
                log.info("connection test: endpoint discovery failed: %s", exc)
            finally:
                release(endpoint)
                tcp_sock.close()
                udp_sock.close()
            result["details"].append(
                "UDP hole punching was not attempted. It needs a second peer in the swarm."
            )
            result["details"].append(
                "Direct TCP was not attempted. It is reported on a transfer once another peer is dialed."
            )
        result["relay"] = self._probe_relay(relay_text)
        result["tracker"] = self._probe_tracker(tracker_text)
        result["details"].append(result["separation_note"])
        with self._lock:
            self.last_test = result
        return result

    def snapshot(self):
        with self._lock:
            transfers = list(self.transfers.values())
            tracker = self.tracker
            relay = self.relay
            settings = dict(self.settings)
            last_test = self.last_test
        views = []
        rows = []
        network = []
        for transfer in transfers:
            transfer.sample_speed()
            views.append(self.transfer_view(transfer))
            for row in peer_rows(transfer.peer):
                row["transfer_id"] = transfer.id
                row["role"] = transfer.role
                rows.append(row)
            network.append({
                "transfer_id": transfer.id,
                "role": transfer.role,
                "filename": transfer.peer.meta.name,
                "endpoint": endpoint_view(transfer.peer),
                "nat": nat_view(transfer.peer),
            })
        return {
            "settings": settings,
            "tracker": self._service_view(tracker, "127.0.0.1"),
            "relay": self._service_view(relay, "127.0.0.1"),
            "transfers": views,
            "peers": rows,
            "network": network,
            "last_test": last_test,
            "logs": self.logs.snapshot(),
        }

    def transfer_view(self, transfer):
        peer = transfer.peer
        total = peer.meta.length
        verified = verified_bytes(peer)
        pieces = peer.meta.num_pieces
        have = len(peer.have)
        if transfer.stopped:
            state = "stopped"
        elif transfer.error:
            state = "error"
        elif transfer.role == "seeder":
            state = "seeding"
        elif peer.complete.is_set():
            state = "complete"
        else:
            state = "downloading"
        progress = 100.0 if pieces == 0 else (100.0 * have / pieces)
        return {
            "id": transfer.id,
            "role": "Seeder" if transfer.role == "seeder" else "Downloader",
            "filename": peer.meta.name,
            "file_path": transfer.file_path,
            "meta_path": transfer.meta_path,
            "state": state,
            "progress": round(progress, 1),
            "pieces_have": have,
            "pieces_total": pieces,
            "size": total,
            "verified_bytes": verified,
            "uploaded_bytes": peer.bytes_uploaded,
            "downloaded_bytes": peer.bytes_downloaded,
            "upload_speed": round(transfer.up_speed, 1),
            "download_speed": round(transfer.down_speed, 1),
            "connected_peers": len(peer.conns),
            "connection_methods": sorted({row["method"] for row in peer_rows(peer)}),
            "sha1": sha1_status(peer),
            "listen_port": peer.listen_port,
            "nat": nat_view(peer),
            "endpoint": endpoint_view(peer),
        }

    def get_transfer(self, transfer_id):
        with self._lock:
            transfer = self.transfers.get(transfer_id)
        if transfer is None:
            raise WebError("no such transfer", 404)
        return transfer

    def _stop_peer(self, transfer):
        transfer.stopped = True
        try:
            transfer.peer.stop()
        except Exception as exc:
            transfer.error = str(exc)
            log.info("stopping transfer %s failed: %s", transfer.id, exc)

    def _require_tracker(self):
        tracker = (self.settings.get("tracker") or "").strip()
        if not tracker:
            raise WebError("set a tracker address, or start the local tracker")
        try:
            return parse_host_port(tracker)
        except ValueError as exc:
            raise WebError(f"tracker address: {exc}") from exc

    def _make_peer(self, meta, path, tracker_addr):
        return Peer(
            meta, path, tracker_addr,
            listen_host=self.settings["listen_host"] or "0.0.0.0",
            listen_port=0,
            announce_interval=0.5,
            rechoke_interval=0.5,
            request_timeout=20,
            nat_config=self._nat_config(),
        )

    def _nat_config(self):
        if self.settings["classic"]:
            return None
        servers = ()
        if self.settings["stun"]:
            text = self.settings["stun_servers"] or ""
            parts = [item.strip() for item in text.split(",") if item.strip()]
            servers = tuple(parse_host_port(item) for item in parts)
        relay = (self.settings["relay"] or "").strip()
        return NatConfig(
            stun_servers=servers,
            stun_timeout=float(self.settings["stun_timeout"]),
            enable_upnp=bool(self.settings["upnp"]),
            enable_natpmp=bool(self.settings["natpmp"]),
            enable_hole_punch=bool(self.settings["punch"]),
            relay_addr=parse_host_port(relay) if relay else None,
        )

    def _destination(self, name):
        raw = (name or "").strip().replace("\\", "/")
        if not raw or raw.startswith("/") or ":" in raw:
            raise WebError("choose a file name inside the download folder")
        parts = [part for part in raw.split("/") if part]
        if not parts or any(part in (".", "..") for part in parts):
            raise WebError("download destination cannot contain '..'")
        path = os.path.join(self.data_dir, "downloads", *parts)
        parent = os.path.dirname(path)
        os.makedirs(parent, exist_ok=True)
        return path

    def _probe_relay(self, relay_text):
        if not relay_text:
            result = "Unavailable"
            result_detail = "no relay address configured"
            log.info("connection test: relay unavailable (%s)", result_detail)
            return result
        try:
            host, port = parse_host_port(relay_text)
            sock = socket.create_connection((host, port), timeout=2)
            sock.close()
        except OSError as exc:
            log.info("connection test: relay unavailable (%s)", exc)
            return "Unavailable"
        log.info("connection test: relay accepts TCP on %s (no file session was opened)", relay_text)
        return "Inactive"

    def _probe_tracker(self, tracker_text):
        if not tracker_text:
            log.info("connection test: tracker address is not set")
            return "Not attempted"
        try:
            host, port = parse_host_port(tracker_text)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            try:
                peer_id = b"-PSWEB-" + os.urandom(13)
                sock.sendto(P.encode_announce(PROBE_INFO_HASH, peer_id, 1), (host, port))
                data, _addr = sock.recvfrom(2048)
                P.decode_peer_list(data)
            finally:
                sock.close()
        except (OSError, ValueError) as exc:
            log.info("connection test: tracker did not answer (%s)", exc)
            return "Failed"
        log.info("connection test: tracker answered an announce")
        return "Reachable"

    @staticmethod
    def _service_view(service, host):
        if service is None:
            return {"running": False, "port": None, "address": None}
        return {"running": True, "port": service.port, "address": f"{host}:{service.port}"}


def safe_filename(name):
    base = os.path.basename((name or "").replace("\\", "/"))
    if not base or base in (".", ".."):
        raise WebError("missing file name")
    return base


def save_upload(upload, directory):
    """Store an upload under a fresh folder so the original file name is kept."""
    name = safe_filename(upload.filename)
    folder = os.path.join(directory, uuid.uuid4().hex)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, name)
    with open(path, "wb") as handle:
        shutil.copyfileobj(upload.file, handle)
    return name, path
