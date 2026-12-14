"""Public-endpoint discovery: STUN, UPnP IGD, and NAT-PMP.

Each step is optional. A timeout or an unsupported router is logged and
skipped. A mapped address is a candidate, not proof that a peer can connect.
"""

import http.client
import logging
import os
import socket
import struct
import time
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlparse

from . import protocol as P

log = logging.getLogger("peershare.nat")

STUN_MAGIC = 0x2112A442
NAT_PMP_PORT = 5351
SSDP_ADDR = ("239.255.255.250", 1900)
WAN_SERVICES = (
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)


class Discovered:
    """What this peer will register. Addresses may be unknown (0.0.0.0 / port 0)."""

    def __init__(self, local_ip, local_tcp, stun_ip, stun_port, mapped_ip, mapped_tcp,
                 mapped_udp, method, hint, flags, cleanups):
        self.local_ip = local_ip
        self.local_tcp = local_tcp
        self.stun_ip = stun_ip
        self.stun_port = stun_port
        self.mapped_ip = mapped_ip
        self.mapped_tcp = mapped_tcp
        self.mapped_udp = mapped_udp
        self.method = method
        self.hint = hint
        self.flags = flags
        self.cleanups = cleanups


def valid_ipv4(ip):
    if not ip or ip.count(".") != 3:
        return False
    try:
        socket.inet_aton(ip)
    except OSError:
        return False
    return True


def local_ipv4(toward):
    """Address this host would use to reach `toward`. Not a public address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(toward)
        ip = sock.getsockname()[0]
        return ip if ip and ip != "0.0.0.0" else "127.0.0.1"
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def nat_hint(local_ip, samples):
    """Describe what the STUN samples can and cannot prove.

    `samples` is a list of (ip, port) from servers that answered. One sample
    cannot tell full-cone NAT from restricted NAT. Two different ports suggest
    a symmetric NAT, which usually breaks hole punching.
    """
    if not samples:
        return "unknown (no STUN response)"
    if all(ip == local_ip for ip, _ in samples):
        return "no NAT detected (mapped address matches the local address)"
    ports = {port for _, port in samples}
    if len(samples) >= 2 and len(ports) > 1:
        return ("likely symmetric NAT (mapped UDP ports differ between servers); "
                "hole punching often fails in this case")
    return ("NAT present; the mapping matched across the servers that answered. "
            "That does not prove full-cone versus restricted NAT, and it does not "
            "prove a later punch will succeed")


def build_binding_request(txid):
    if len(txid) != 12:
        raise ValueError("STUN transaction id must be 12 bytes")
    return struct.pack("!HHI", 0x0001, 0, STUN_MAGIC) + txid


def build_binding_success(txid, ip, port):
    """XOR-MAPPED-ADDRESS success response. Used by tests and by nothing on the wire path."""
    xport = port ^ (STUN_MAGIC >> 16)
    xip = struct.unpack("!I", socket.inet_aton(ip))[0] ^ STUN_MAGIC
    value = struct.pack("!BBHI", 0, 0x01, xport, xip)
    attr = struct.pack("!HH", 0x0020, len(value)) + value
    return struct.pack("!HHI", 0x0101, len(attr), STUN_MAGIC) + txid + attr


def _padded(length):
    return (length + 3) & ~3


def parse_binding_response(data, txid):
    """Return (ip, port) from a Binding Success, or None if it is not one we sent."""
    if len(data) < 20:
        return None
    msg_type, msg_len, magic = struct.unpack_from("!HHI", data, 0)
    if msg_type != 0x0101 or magic != STUN_MAGIC or data[8:20] != txid:
        return None
    off = 20
    end = min(len(data), 20 + msg_len)
    classic = None
    while off + 4 <= end:
        atype, alen = struct.unpack_from("!HH", data, off)
        value = data[off + 4:off + 4 + alen]
        if atype == 0x0020 and len(value) >= 8 and value[1] == 0x01:
            (xport,) = struct.unpack_from("!H", value, 2)
            (xip,) = struct.unpack_from("!I", value, 4)
            ip = socket.inet_ntoa(struct.pack("!I", xip ^ STUN_MAGIC))
            return ip, xport ^ (STUN_MAGIC >> 16)
        if atype == 0x0001 and len(value) >= 8 and value[1] == 0x01:
            (port,) = struct.unpack_from("!H", value, 2)
            classic = (socket.inet_ntoa(value[4:8]), port)
        off += 4 + _padded(alen)
    return classic


def stun_query(sock, server, timeout):
    """Binding request on an already-bound UDP socket. None on timeout or a bad reply."""
    previous = sock.gettimeout()
    txid = os.urandom(12)
    try:
        sock.settimeout(timeout)
        sock.sendto(build_binding_request(txid), server)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                data, _addr = sock.recvfrom(2048)
            except socket.timeout:
                return None
            parsed = parse_binding_response(data, txid)
            if parsed:
                return parsed
        return None
    except OSError:
        return None
    finally:
        try:
            sock.settimeout(previous)
        except OSError:
            pass


def parse_proc_net_route(text):
    """Default gateway from a /proc/net/route body, or None."""
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        dest, gateway = parts[1], parts[2]
        if dest == "00000000" and gateway != "00000000" and len(gateway) == 8:
            try:
                raw = bytes.fromhex(gateway)
            except ValueError:
                continue
            return socket.inet_ntoa(raw[::-1])
    return None


def parse_route_print(text):
    """Default gateway from `route print -4` output, or None."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            if valid_ipv4(parts[2]) and parts[2] != "0.0.0.0":
                return parts[2]
    return None


def default_gateway():
    """Best-effort IPv4 default gateway, or None if it cannot be read."""
    import sys
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/net/route", encoding="utf-8", errors="replace") as handle:
                return parse_proc_net_route(handle.read())
        if sys.platform == "win32":
            import subprocess
            output = subprocess.check_output(
                ["route", "print", "-4"], text=True, timeout=3, stderr=subprocess.DEVNULL,
            )
            return parse_route_print(output)
    except (OSError, subprocess_error()):
        return None
    return None


def subprocess_error():
    import subprocess
    return subprocess.SubprocessError


def natpmp_map(gateway, internal_port, protocol, timeout, lifetime=3600, external_port=0):
    """Map a TCP or UDP port with NAT-PMP. Return (external_ip, external_port) or None."""
    if not valid_ipv4(gateway):
        log.info("NAT-PMP not available: no gateway")
        return None
    opcode = 1 if protocol.upper() == "UDP" else 2
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(b"\x00\x00", (gateway, NAT_PMP_PORT))
        data, _addr = sock.recvfrom(64)
        if len(data) < 12 or data[0] != 0 or data[1] != 128:
            log.info("NAT-PMP not available: unexpected external-address reply from %s", gateway)
            return None
        (result,) = struct.unpack("!H", data[2:4])
        if result != 0:
            log.info("NAT-PMP external-address request failed with code %d", result)
            return None
        external_ip = socket.inet_ntoa(data[8:12])
        request = struct.pack(
            "!BBHHHI", 0, opcode, 0, internal_port, external_port or internal_port, lifetime,
        )
        sock.sendto(request, (gateway, NAT_PMP_PORT))
        data, _addr = sock.recvfrom(64)
        if len(data) < 16 or data[1] != (128 | opcode):
            log.info("NAT-PMP not available: unexpected map reply from %s", gateway)
            return None
        (result,) = struct.unpack("!H", data[2:4])
        if result != 0:
            log.info("NAT-PMP %s map failed with code %d", protocol.upper(), result)
            return None
        _internal, mapped = struct.unpack_from("!HH", data, 8)
        if lifetime == 0:
            log.info("NAT-PMP removed %s mapping for local port %d", protocol.upper(), internal_port)
        else:
            log.info("NAT-PMP mapped %s %s:%d -> %s:%d",
                     protocol.upper(), gateway, internal_port, external_ip, mapped)
        return external_ip, mapped
    except OSError as exc:
        log.info("NAT-PMP not available at %s: %s", gateway, exc)
        return None
    finally:
        sock.close()


def ssdp_search(timeout, dest=SSDP_ADDR):
    """Return LOCATION URLs from SSDP replies. Empty when no gateway answers."""
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        "\r\n"
    ).encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    found = []
    try:
        sock.sendto(message, dest)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                data, _addr = sock.recvfrom(65535)
            except socket.timeout:
                break
            text = data.decode("utf-8", "replace")
            for line in text.splitlines():
                if line.lower().startswith("location:"):
                    location = line.split(":", 1)[1].strip()
                    if location and location not in found:
                        found.append(location)
    except OSError as exc:
        log.info("UPnP not available: SSDP failed (%s)", exc)
        return []
    finally:
        sock.close()
    return found


def _local_name(tag):
    return tag.rsplit("}", 1)[-1]


def control_urls(xml_bytes):
    """Return (service_type, control_path) pairs from a device description."""
    root = ET.fromstring(xml_bytes)
    found = []
    for node in root.iter():
        if _local_name(node.tag) != "service":
            continue
        service_type = control = None
        for child in list(node):
            name = _local_name(child.tag)
            if name == "serviceType":
                service_type = (child.text or "").strip()
            elif name == "controlURL":
                control = (child.text or "").strip()
        if service_type in WAN_SERVICES and control:
            found.append((service_type, control))
    return found


def _http(url, method="GET", body=b"", headers=None, timeout=2):
    parts = urlparse(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def _soap(control_url, service_type, action, inner, timeout):
    envelope = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        f"<s:Body><u:{action} xmlns:u=\"{service_type}\">{inner}</u:{action}></s:Body>"
        "</s:Envelope>"
    ).encode()
    status, payload = _http(control_url, "POST", envelope, {
        "Content-Type": "text/xml; charset=\"utf-8\"",
        "SOAPAction": f'"{service_type}#{action}"',
    }, timeout)
    if status >= 400:
        raise OSError(f"SOAP {action} returned HTTP {status}")
    return payload


def _xml_text(payload, name):
    root = ET.fromstring(payload)
    for node in root.iter():
        if _local_name(node.tag) == name and node.text:
            return node.text.strip()
    return None


def upnp_map(local_ip, internal_port, protocol, timeout, lifetime=3600):
    """Map `protocol` (TCP or UDP). Return (external_ip, external_port, undo) or None.

    `undo` is a zero-argument function that tries to delete the mapping.
    """
    try:
        locations = ssdp_search(timeout)
    except Exception as exc:
        log.info("UPnP not available: %s", exc)
        return None
    if not locations:
        log.info("UPnP not available: no InternetGatewayDevice answered SSDP")
        return None
    last_error = "gateway XML had no usable WAN connection"
    for location in locations:
        try:
            mapped = _upnp_map_location(
                location, local_ip, internal_port, protocol, timeout, lifetime,
            )
        except Exception as exc:
            last_error = str(exc)
            log.info("UPnP gateway %s rejected %s port %d: %s", location, protocol, internal_port, exc)
            continue
        if mapped:
            return mapped
    log.info("UPnP not available: %s", last_error)
    return None


def _upnp_map_location(location, local_ip, internal_port, protocol, timeout, lifetime):
    status, body = _http(location, timeout=timeout)
    if status >= 400:
        raise OSError(f"device description HTTP {status}")
    services = control_urls(body)
    if not services:
        return None
    service_type, control_path = services[0]
    control_url = urljoin(location, control_path)
    external_ip = _xml_text(_soap(
        control_url, service_type, "GetExternalIPAddress", "", timeout,
    ), "NewExternalIPAddress")
    if not valid_ipv4(external_ip):
        external_ip = None
    inner = (
        "<NewRemoteHost></NewRemoteHost>"
        f"<NewExternalPort>{internal_port}</NewExternalPort>"
        f"<NewProtocol>{protocol.upper()}</NewProtocol>"
        f"<NewInternalPort>{internal_port}</NewInternalPort>"
        f"<NewInternalClient>{local_ip}</NewInternalClient>"
        "<NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>PeerShare</NewPortMappingDescription>"
        f"<NewLeaseDuration>{lifetime}</NewLeaseDuration>"
    )
    _soap(control_url, service_type, "AddPortMapping", inner, timeout)
    log.info("UPnP mapped %s %s:%d -> %s:%d",
             protocol.upper(), local_ip, internal_port, external_ip or "unknown", internal_port)

    def undo():
        delete = (
            "<NewRemoteHost></NewRemoteHost>"
            f"<NewExternalPort>{internal_port}</NewExternalPort>"
            f"<NewProtocol>{protocol.upper()}</NewProtocol>"
        )
        try:
            _soap(control_url, service_type, "DeletePortMapping", delete, timeout)
            log.info("UPnP removed %s mapping for local port %d", protocol.upper(), internal_port)
        except Exception as exc:
            log.info("UPnP cleanup for port %d failed: %s", internal_port, exc)

    return external_ip, internal_port, undo


def release(discovered):
    """Drop router mappings created for this peer. Failures are logged, not raised."""
    if discovered is None:
        return
    for undo in discovered.cleanups:
        try:
            undo()
        except Exception as exc:
            log.info("port mapping cleanup failed: %s", exc)


def discover(udp_sock, listen_host, local_tcp, config, toward):
    """Find what this peer should advertise. Network errors become unknown endpoints."""
    if listen_host and listen_host not in ("0.0.0.0", ""):
        real_ip = listen_host
    else:
        real_ip = local_ipv4(toward)
    advertise = real_ip
    if config.advertise_local_ip:
        if valid_ipv4(config.advertise_local_ip):
            advertise = config.advertise_local_ip
        else:
            log.info("ignoring invalid advertised local IP %r", config.advertise_local_ip)

    udp_port = udp_sock.getsockname()[1]
    samples = []
    stun_ip, stun_port = None, None
    if not config.stun_servers:
        log.info("STUN not configured")
    for host, port in config.stun_servers:
        log.info("STUN query %s:%d", host, port)
        found = stun_query(udp_sock, (host, port), config.stun_timeout)
        if not found:
            log.info("STUN %s:%d failed (timeout or no Binding Success)", host, port)
            continue
        ip, mapped = found
        samples.append((ip, mapped))
        stun_ip, stun_port = ip, mapped
        log.info("STUN %s:%d observed public UDP %s:%d", host, port, ip, mapped)

    hint = nat_hint(real_ip, samples)
    log.info("STUN discovery result: %s", hint)

    mapped_ip = None
    mapped_tcp = 0
    mapped_udp = 0
    method = None
    cleanups = []

    manual = config.manual_public_ip
    if manual:
        if valid_ipv4(manual):
            mapped_ip = manual
            mapped_tcp = config.manual_public_port or local_tcp
            method = "manual"
            log.info(
                "using manual public TCP endpoint %s:%d (not verified by connecting to it)",
                mapped_ip, mapped_tcp,
            )
        else:
            log.info("ignoring invalid manual public IP %r", manual)
    else:
        if config.enable_upnp:
            tcp_map = upnp_map(real_ip, local_tcp, "TCP", config.upnp_timeout, config.map_lifetime)
            if tcp_map:
                mapped_ip, mapped_tcp, undo = tcp_map
                method = "upnp"
                cleanups.append(undo)
            udp_map = upnp_map(real_ip, udp_port, "UDP", config.upnp_timeout, config.map_lifetime)
            if udp_map:
                udp_ip, mapped_udp, undo = udp_map
                mapped_ip = mapped_ip or udp_ip
                cleanups.append(undo)
        if config.enable_natpmp and mapped_tcp == 0:
            gateway = default_gateway()
            if not gateway:
                log.info("NAT-PMP not available: no default gateway")
            else:
                tcp_map = natpmp_map(
                    gateway, local_tcp, "TCP", config.natpmp_timeout, config.map_lifetime,
                )
                if tcp_map:
                    mapped_ip, mapped_tcp = tcp_map
                    method = "natpmp"
                    cleanups.append(lambda gw=gateway, port=local_tcp: natpmp_map(
                        gw, port, "TCP", config.natpmp_timeout, lifetime=0,
                    ))
        if config.enable_natpmp and mapped_udp == 0:
            gateway = default_gateway()
            if gateway:
                udp_map = natpmp_map(
                    gateway, udp_port, "UDP", config.natpmp_timeout, config.map_lifetime,
                )
                if udp_map:
                    udp_ip, mapped_udp = udp_map
                    mapped_ip = mapped_ip or udp_ip
                    cleanups.append(lambda gw=gateway, port=udp_port: natpmp_map(
                        gw, port, "UDP", config.natpmp_timeout, lifetime=0,
                    ))

    if mapped_tcp and not valid_ipv4(mapped_ip) and stun_ip:
        mapped_ip = stun_ip

    flags = 0
    if mapped_tcp and valid_ipv4(mapped_ip):
        flags |= P.FLAG_TCP_MAPPED
    else:
        mapped_tcp = 0
        if not valid_ipv4(mapped_ip):
            mapped_ip = "0.0.0.0"
    if stun_ip and stun_port:
        flags |= P.FLAG_STUN_OK
    else:
        stun_ip, stun_port = "0.0.0.0", 0
    if config.enable_hole_punch:
        flags |= P.FLAG_PUNCH
    if not mapped_udp:
        mapped_udp = 0

    log.info("private endpoint %s:%d", advertise, local_tcp)
    if flags & P.FLAG_TCP_MAPPED:
        log.info("public TCP endpoint %s:%d via %s", mapped_ip, mapped_tcp, method or "derived")
    else:
        log.info("public TCP endpoint unknown (no UPnP, NAT-PMP, or manual mapping)")
    if flags & P.FLAG_STUN_OK:
        log.info("public UDP endpoint %s:%d via STUN", stun_ip, stun_port)
    else:
        log.info("public UDP endpoint unknown")
    if mapped_udp:
        log.info("router-mapped UDP port %d on %s", mapped_udp, mapped_ip)

    return Discovered(
        advertise, local_tcp, stun_ip, stun_port,
        mapped_ip or "0.0.0.0", mapped_tcp, mapped_udp,
        method, hint, flags, cleanups,
    )
