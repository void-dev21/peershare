"""Wire formats.

Peer-to-peer messages (TCP) are framed as:
    4-byte big-endian length | 1-byte message type | payload

Tracker messages (UDP) are one datagram each.

ANNOUNCE / PEER_LIST are the original messages (a TCP port and an address the
tracker observed). ANNOUNCE2 / PEER_LIST2 / TRY_CONNECT carry local, STUN, and
mapped endpoints so peers can try direct paths and UDP hole punching. They do
not by themselves open a TCP connection.
"""

import socket
import struct

MAX_PAYLOAD = 2 * 1024 * 1024
MAGIC = b"PEERSHARE1"
ID_LEN = 20  # info hashes and peer IDs are both 20 bytes

# Peer-to-peer message types (TCP)
CHOKE, UNCHOKE, INTERESTED, NOT_INTERESTED, HAVE, BITFIELD, REQUEST, PIECE, HANDSHAKE = range(9)

# Tracker message types (UDP)
ANNOUNCE, PEER_LIST = 20, 21
ANNOUNCE2, PEER_LIST2, TRY_CONNECT = 22, 23, 24
MAX_UDP_PEERS = 50

# Bits in the NAT announce flags byte.
FLAG_TCP_MAPPED = 0x01  # public_ip:public_tcp is an inbound TCP mapping
FLAG_STUN_OK = 0x02
FLAG_PUNCH = 0x04

# peer_id + local + public TCP + observed UDP + STUN UDP + mapped UDP + flags
_RECORD_LEN = ID_LEN + 4 + 2 + 4 + 2 + 4 + 2 + 4 + 2 + 2 + 1


class ProtocolError(Exception):
    """A message was malformed or violated the protocol."""


# ---------------------------------------------------------------- TCP framing

def encode(msg_type, payload=b""):
    body = bytes([msg_type]) + payload
    return struct.pack("!I", len(body)) + body


def msg_simple(msg_type):
    return encode(msg_type)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by remote peer")
        buf += chunk
    return bytes(buf)


def recv_message(sock):
    """Read one framed message and return (type, payload)."""
    (length,) = struct.unpack("!I", recv_exact(sock, 4))
    if not 1 <= length <= MAX_PAYLOAD + 1:
        raise ProtocolError(f"bad message length {length}")
    body = recv_exact(sock, length)
    return body[0], body[1:]


def _check_index(index, num_pieces):
    if not 0 <= index < num_pieces:
        raise ProtocolError(f"piece index {index} out of range")


# ---------------------------------------------------------------- handshake

def encode_handshake(info_hash, peer_id):
    return encode(HANDSHAKE, MAGIC + info_hash + peer_id)


def decode_handshake(payload):
    if len(payload) != len(MAGIC) + 2 * ID_LEN or not payload.startswith(MAGIC):
        raise ProtocolError("bad handshake")
    off = len(MAGIC)
    return payload[off:off + ID_LEN], payload[off + ID_LEN:off + 2 * ID_LEN]


# ---------------------------------------------------------------- piece messages

def msg_bitfield(have, num_pieces):
    """One bit per piece, most significant bit first."""
    buf = bytearray((num_pieces + 7) // 8)
    for i in have:
        buf[i // 8] |= 0x80 >> (i % 8)
    return encode(BITFIELD, bytes(buf))


def decode_bitfield(payload, num_pieces):
    if len(payload) != (num_pieces + 7) // 8:
        raise ProtocolError("bad bitfield length")
    return {i for i in range(num_pieces) if payload[i // 8] & (0x80 >> (i % 8))}


def msg_have(index):
    return encode(HAVE, struct.pack("!I", index))


def msg_request(index):
    return encode(REQUEST, struct.pack("!I", index))


def decode_index(payload, num_pieces):
    if len(payload) != 4:
        raise ProtocolError("bad index message")
    (index,) = struct.unpack("!I", payload)
    _check_index(index, num_pieces)
    return index


def msg_piece(index, data):
    return encode(PIECE, struct.pack("!I", index) + data)


def decode_piece(payload, num_pieces):
    if len(payload) < 4:
        raise ProtocolError("bad piece message")
    (index,) = struct.unpack("!I", payload[:4])
    _check_index(index, num_pieces)
    return index, payload[4:]


# ---------------------------------------------------------------- tracker (UDP)

def encode_announce(info_hash, peer_id, port):
    return bytes([ANNOUNCE]) + info_hash + peer_id + struct.pack("!H", port)


def decode_announce(data):
    if len(data) != 1 + 2 * ID_LEN + 2 or data[0] != ANNOUNCE:
        raise ProtocolError("bad announce")
    info_hash = data[1:1 + ID_LEN]
    peer_id = data[1 + ID_LEN:1 + 2 * ID_LEN]
    (port,) = struct.unpack("!H", data[1 + 2 * ID_LEN:])
    return info_hash, peer_id, port


def encode_peer_list(info_hash, peers):
    peers = peers[:MAX_UDP_PEERS]
    body = b"".join(socket.inet_aton(ip) + struct.pack("!H", port) for ip, port in peers)
    return bytes([PEER_LIST]) + info_hash + struct.pack("!H", len(peers)) + body


def decode_peer_list(data):
    header = 1 + ID_LEN + 2
    if len(data) < header or data[0] != PEER_LIST:
        raise ProtocolError("bad peer list")
    (count,) = struct.unpack("!H", data[1 + ID_LEN:header])
    if len(data) != header + 6 * count:
        raise ProtocolError("peer list length mismatch")
    peers = []
    for k in range(count):
        off = header + 6 * k
        ip = socket.inet_ntoa(data[off:off + 4])
        (port,) = struct.unpack("!H", data[off + 4:off + 6])
        peers.append((ip, port))
    return peers


def _pack_ip(ip):
    return socket.inet_aton(ip or "0.0.0.0")


def _unpack_ip(raw):
    return socket.inet_ntoa(raw)


class PeerRecord:
    """One peer as the tracker describes it to the rest of the swarm."""

    def __init__(self, peer_id, local_ip, local_tcp, public_ip, public_tcp,
                 observed_ip, observed_udp, stun_ip, stun_udp, mapped_udp, flags):
        self.peer_id = bytes(peer_id)
        self.local_ip = local_ip
        self.local_tcp = int(local_tcp)
        self.public_ip = public_ip
        self.public_tcp = int(public_tcp)
        self.observed_ip = observed_ip
        self.observed_udp = int(observed_udp)
        self.stun_ip = stun_ip
        self.stun_udp = int(stun_udp)
        self.mapped_udp = int(mapped_udp)
        self.flags = int(flags)

    def __eq__(self, other):
        if not isinstance(other, PeerRecord):
            return NotImplemented
        return self.__dict__ == other.__dict__

    def __repr__(self):
        return (f"PeerRecord(local={self.local_ip}:{self.local_tcp}, "
                f"public={self.public_ip}:{self.public_tcp}, "
                f"observed={self.observed_ip}:{self.observed_udp}, "
                f"stun={self.stun_ip}:{self.stun_udp}, mapped_udp={self.mapped_udp})")


def _pack_record(rec):
    return (rec.peer_id + _pack_ip(rec.local_ip) + struct.pack("!H", rec.local_tcp)
            + _pack_ip(rec.public_ip) + struct.pack("!H", rec.public_tcp)
            + _pack_ip(rec.observed_ip) + struct.pack("!H", rec.observed_udp)
            + _pack_ip(rec.stun_ip) + struct.pack("!H", rec.stun_udp)
            + struct.pack("!HB", rec.mapped_udp, rec.flags))


def _unpack_record(data, off):
    end = off + _RECORD_LEN
    if len(data) < end:
        raise ProtocolError("truncated peer record")
    peer_id = data[off:off + ID_LEN]
    off += ID_LEN
    local_ip = _unpack_ip(data[off:off + 4]); off += 4
    (local_tcp,) = struct.unpack("!H", data[off:off + 2]); off += 2
    public_ip = _unpack_ip(data[off:off + 4]); off += 4
    (public_tcp,) = struct.unpack("!H", data[off:off + 2]); off += 2
    observed_ip = _unpack_ip(data[off:off + 4]); off += 4
    (observed_udp,) = struct.unpack("!H", data[off:off + 2]); off += 2
    stun_ip = _unpack_ip(data[off:off + 4]); off += 4
    (stun_udp,) = struct.unpack("!H", data[off:off + 2]); off += 2
    mapped_udp, flags = struct.unpack("!HB", data[off:off + 3])
    return PeerRecord(peer_id, local_ip, local_tcp, public_ip, public_tcp,
                      observed_ip, observed_udp, stun_ip, stun_udp, mapped_udp, flags)


def encode_announce2(info_hash, peer_id, local_ip, local_tcp, public_ip, public_tcp,
                     stun_ip, stun_udp, mapped_udp, flags):
    """Register local, mapped, and STUN endpoints. The tracker fills in the address it sees."""
    tail = (peer_id + _pack_ip(local_ip) + struct.pack("!H", local_tcp)
            + _pack_ip(public_ip) + struct.pack("!H", public_tcp)
            + _pack_ip(stun_ip) + struct.pack("!H", stun_udp)
            + struct.pack("!HB", mapped_udp, flags))
    return bytes([ANNOUNCE2]) + info_hash + tail


def decode_announce2(data):
    # type + hash + peer id + local ip/port + public ip/port + stun ip/port + mapped udp + flags
    size = 1 + ID_LEN + ID_LEN + 4 + 2 + 4 + 2 + 4 + 2 + 2 + 1
    if len(data) != size or data[0] != ANNOUNCE2:
        raise ProtocolError("bad extended announce")
    off = 1
    info_hash = data[off:off + ID_LEN]; off += ID_LEN
    peer_id = data[off:off + ID_LEN]; off += ID_LEN
    local_ip = _unpack_ip(data[off:off + 4]); off += 4
    (local_tcp,) = struct.unpack("!H", data[off:off + 2]); off += 2
    public_ip = _unpack_ip(data[off:off + 4]); off += 4
    (public_tcp,) = struct.unpack("!H", data[off:off + 2]); off += 2
    stun_ip = _unpack_ip(data[off:off + 4]); off += 4
    (stun_udp,) = struct.unpack("!H", data[off:off + 2]); off += 2
    mapped_udp, flags = struct.unpack("!HB", data[off:off + 3])
    return (info_hash, peer_id, local_ip, local_tcp, public_ip, public_tcp,
            stun_ip, stun_udp, mapped_udp, flags)


def encode_peer_list2(info_hash, relay_ip, relay_port, observed_ip, observed_port, peers):
    """Reply to ANNOUNCE2.

    `observed_*` is the announcer's own UDP source, so it can compare that with STUN.
    `peers` is a list of PeerRecord for everyone else.
    """
    peers = list(peers)[:MAX_UDP_PEERS]
    body = b"".join(_pack_record(rec) for rec in peers)
    return (bytes([PEER_LIST2]) + info_hash + _pack_ip(relay_ip) + struct.pack("!H", relay_port)
            + _pack_ip(observed_ip) + struct.pack("!H", observed_port)
            + struct.pack("!H", len(peers)) + body)


def decode_peer_list2(data):
    header = 1 + ID_LEN + 4 + 2 + 4 + 2 + 2
    if len(data) < header or data[0] != PEER_LIST2:
        raise ProtocolError("bad extended peer list")
    off = 1
    info_hash = data[off:off + ID_LEN]; off += ID_LEN
    relay_ip = _unpack_ip(data[off:off + 4]); off += 4
    (relay_port,) = struct.unpack("!H", data[off:off + 2]); off += 2
    observed_ip = _unpack_ip(data[off:off + 4]); off += 4
    (observed_port,) = struct.unpack("!H", data[off:off + 2]); off += 2
    (count,) = struct.unpack("!H", data[off:off + 2]); off += 2
    if len(data) != header + _RECORD_LEN * count:
        raise ProtocolError("extended peer list length mismatch")
    peers = []
    for _ in range(count):
        peers.append(_unpack_record(data, off))
        off += _RECORD_LEN
    return info_hash, (relay_ip, relay_port), (observed_ip, observed_port), peers


def encode_try_connect(info_hash, record):
    """Ask a peer that announced earlier to attempt this new peer now."""
    return bytes([TRY_CONNECT]) + info_hash + _pack_record(record)


def decode_try_connect(data):
    if len(data) != 1 + ID_LEN + _RECORD_LEN or data[0] != TRY_CONNECT:
        raise ProtocolError("bad try-connect")
    info_hash = data[1:1 + ID_LEN]
    return info_hash, _unpack_record(data, 1 + ID_LEN)
