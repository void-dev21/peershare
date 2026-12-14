"""NAT settings for one peer.

Nothing here opens a socket. Discovery, hole punching, and the relay read
these values and treat a failure as a failure.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple


def parse_host_port(text, default_port=None):
    """Parse ``host:port``. The host may be a name or an IPv4 address."""
    if ":" not in text:
        if default_port is None:
            raise ValueError(f"expected host:port, got {text!r}")
        return text, default_port
    host, port = text.rsplit(":", 1)
    return host, int(port)


@dataclass
class NatConfig:
    """What a peer should try. Defaults are conservative timeouts, not guarantees."""

    stun_servers: Tuple[Tuple[str, int], ...] = (
        ("stun.l.google.com", 19302),
        ("stun.cloudflare.com", 3478),
    )
    stun_timeout: float = 2.0
    enable_upnp: bool = True
    enable_natpmp: bool = True
    enable_hole_punch: bool = True
    # Operator-supplied public TCP endpoint. Used as-is; it is not checked.
    manual_public_ip: Optional[str] = None
    manual_public_port: Optional[int] = None
    # Address other LAN peers should dial. Defaults to the address we bind.
    advertise_local_ip: Optional[str] = None
    relay_addr: Optional[Tuple[str, int]] = None
    punch_attempts: int = 8
    punch_interval: float = 0.25
    tcp_timeout: float = 3.0
    upnp_timeout: float = 1.0
    natpmp_timeout: float = 0.5
    map_lifetime: int = 3600
