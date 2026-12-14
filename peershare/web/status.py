"""Turn a live Peer into the fields the lab UI shows.

These functions only read state the engine already recorded. They do not
classify NAT types, and a punch result is never reported as a TCP session.
"""

from .. import protocol as P

METHOD_LABELS = {
    "mapped-tcp": "Mapped TCP",
    "local": "Private IP",
    "observed-ip-local-port": "Observed IP",
    "relay": "Relay",
    "unknown": "Unknown",
}


def blank_ip(ip):
    if not ip or ip == "0.0.0.0":
        return None
    return ip


def verified_bytes(peer):
    return sum(peer.meta.piece_size(index) for index in list(peer.have))


def method_label(method):
    return METHOD_LABELS.get(method or "unknown", "Unknown")


def stun_status(peer):
    config = peer.nat_config
    if config is None or not config.stun_servers:
        return "Not attempted"
    if peer._endpoint is None:
        return "Pending"
    if peer._endpoint.flags & P.FLAG_STUN_OK:
        return "Successful"
    return "Failed"


def mapping_status(peer):
    """UPnP / NAT-PMP only. A manual address is reported separately."""
    config = peer.nat_config
    if config is None or (not config.enable_upnp and not config.enable_natpmp):
        return "Not attempted"
    if peer._endpoint is None:
        return "Pending"
    if peer._endpoint.method in ("upnp", "natpmp"):
        return "Available"
    # The engine logs one failure for a missing router and a rejected mapping.
    return "Failed"


def punch_status(peer):
    config = peer.nat_config
    if config is None or not config.enable_hole_punch:
        return "Not attempted"
    values = list(peer.punch_results.values())
    if any(value is True for value in values):
        return "Successful"
    if any(value is None for value in values):
        return "Pending"
    if any(value is False for value in values):
        return "Failed"
    return "Not attempted"


def direct_tcp_status(peer):
    connections = list(peer.conns.values())
    if any(conn.method != "relay" for conn in connections):
        return "Connected"
    if peer._connecting:
        return "Pending"
    if any(value == "failed" for value in peer.direct_results.values()):
        return "Failed"
    return "Not attempted"


def relay_status(peer):
    if any(conn.method == "relay" for conn in peer.conns.values()):
        return "Active"
    client = peer._relay_client
    if client is not None and client.registered.is_set():
        return "Inactive"
    return "Unavailable"


def sha1_status(peer):
    if peer.sha1_failures and not peer.is_complete:
        return "failed piece, retrying"
    if peer.is_complete:
        return "verified"
    if peer.have:
        return "in progress"
    return "not started"


def endpoint_view(peer):
    """Addresses this peer actually discovered. Missing values stay null."""
    endpoint = peer._endpoint
    udp_port = None
    if peer._udp is not None:
        try:
            udp_port = peer._udp.getsockname()[1]
        except OSError:
            udp_port = None
    observed = None
    if peer.tracker_observed:
        observed = {"ip": peer.tracker_observed[0], "port": peer.tracker_observed[1]}
    if endpoint is None:
        return {
            "private_ip": None,
            "public_ip": None,
            "public_ip_source": None,
            "local_tcp_port": peer.listen_port or None,
            "local_udp_port": udp_port,
            "stun": None,
            "mapped_tcp_port": None,
            "mapped_udp_port": None,
            "manual_public": None,
            "tracker_observed_udp": observed,
            "hint": None,
        }
    stun_ip = blank_ip(endpoint.stun_ip)
    mapped_ip = blank_ip(endpoint.mapped_ip)
    public_ip = stun_ip or mapped_ip
    if stun_ip:
        source = "STUN"
    elif endpoint.method == "manual" and mapped_ip:
        source = "manual"
    elif endpoint.method in ("upnp", "natpmp") and mapped_ip:
        source = endpoint.method
    else:
        source = None
    stun = None
    if stun_ip and endpoint.stun_port:
        stun = {"ip": stun_ip, "port": endpoint.stun_port}
    return {
        "private_ip": blank_ip(endpoint.local_ip),
        "public_ip": public_ip,
        "public_ip_source": source,
        "local_tcp_port": peer.listen_port or endpoint.local_tcp or None,
        "local_udp_port": udp_port,
        "stun": stun,
        "mapped_tcp_port": endpoint.mapped_tcp or None,
        "mapped_udp_port": endpoint.mapped_udp or None,
        "manual_public": endpoint.method == "manual",
        "tracker_observed_udp": observed,
        "hint": endpoint.hint,
    }


def nat_view(peer):
    return {
        "stun": stun_status(peer),
        "port_mapping": mapping_status(peer),
        "udp_hole_punch": punch_status(peer),
        "direct_tcp": direct_tcp_status(peer),
        "relay": relay_status(peer),
        "separation_note": (
            "A successful UDP hole punch does not establish the TCP connection "
            "used to transfer pieces."
        ),
    }


def peer_rows(peer):
    rows = []
    for conn in list(peer.conns.values()):
        addr = conn.addr or ("", 0)
        ip = addr[0] if addr else ""
        port = addr[1] if addr and len(addr) > 1 else 0
        rows.append({
            "peer_id": conn.peer_id.hex(),
            "ip": ip,
            "port": port,
            "method": method_label(conn.method),
            "status": "connected",
        })
    return rows
