"""Wire formats.

Peer-to-peer messages (TCP) are framed as:
    4-byte big-endian length | 1-byte message type | payload

Tracker messages (UDP) are one datagram each, see encode_announce / encode_peer_list.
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
MAX_UDP_PEERS = 50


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
