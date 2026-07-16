"""
Network utility helpers.

Auto-detection of the default interface and gateway avoids the hardcoded "eth0"
from the original script — a common mistake that breaks on macOS (en0), Windows,
or any non-standard Linux setup.

We use scapy's own routing table interrogation rather than shelling out to
`ip route` / `route -n`, keeping things cross-platform and not dependent on
system tools being installed. On macOS, scapy reads the BSD routing socket;
on Linux, it reads /proc/net/route.
"""

from __future__ import annotations

import logging
import socket

import scapy.all as scapy  # type: ignore[import-untyped]

logger = logging.getLogger(__name__)


def get_default_interface() -> str:
    """
    Return the name of the default network interface (the one used for
    default-route traffic).

    Strategy:
    1. Ask scapy for the interface associated with the default route
    2. Fall back to opening a UDP socket to 8.8.8.8 and reading its source IP,
       then match that IP to an interface
    3. Final fallback: return "eth0" with a warning

    The socket trick works because connecting a UDP socket doesn't send any
    packets — it just asks the kernel which source address would be used, which
    implicitly tells us the interface.
    """
    # Strategy 1: scapy routing table
    try:
        iface: str = scapy.conf.iface  # type: ignore[assignment]
        if iface:
            logger.debug("Default interface from scapy: %s", iface)
            return str(iface)
    except Exception:
        logger.debug("scapy conf.iface unavailable", exc_info=True)

    # Strategy 2: UDP socket source IP → interface name
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip: str = s.getsockname()[0]
        # Match local_ip to a scapy interface
        for net_if, addrs in scapy.conf.ifaces.data.items():  # type: ignore[attr-defined]
            try:
                if hasattr(addrs, "ip") and addrs.ip == local_ip:
                    logger.debug("Default interface via socket: %s (%s)", net_if, local_ip)
                    return str(net_if)
            except Exception:
                continue
    except Exception:
        logger.debug("Socket-based interface detection failed", exc_info=True)

    # Final fallback
    logger.warning(
        "Could not auto-detect default interface. Falling back to 'eth0'. "
        "Use --interface to specify explicitly."
    )
    return "eth0"


def get_default_gateway() -> str | None:
    """
    Return the IPv4 address of the default gateway, or None if not found.

    Uses scapy's route table. The default gateway is the route entry with
    network '0.0.0.0' (catches all destinations).
    """
    try:
        # scapy.conf.route.routes is a list of (net, mask, gw, iface, ifaddr, metric)
        for route in scapy.conf.route.routes:  # type: ignore[attr-defined]
            net, mask, gw, iface, ifaddr, metric = route
            if net == 0 and mask == 0 and gw != "0.0.0.0":
                logger.debug("Default gateway: %s (via %s)", gw, iface)
                return str(gw)
    except Exception:
        logger.debug("scapy route interrogation failed", exc_info=True)

    # Fallback: parse /proc/net/route on Linux
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    # Gateway is in little-endian hex
                    gw_hex = parts[2]
                    gw_bytes = bytes.fromhex(gw_hex)[::-1]
                    gw_ip = socket.inet_ntoa(gw_bytes)
                    logger.debug("Default gateway from /proc/net/route: %s", gw_ip)
                    return gw_ip
    except (FileNotFoundError, PermissionError, ValueError):
        pass

    logger.warning("Could not determine default gateway. Gateway-specific rules disabled.")
    return None


def get_mac_for_ip(ip: str, interface: str, timeout: float = 2.0) -> str | None:
    """
    Send an ARP WHO_HAS and return the MAC from the first reply.

    Used by the CLI --verify-gateway option to probe the real gateway MAC
    before the learning period starts, mitigating the startup-under-attack problem.

    This function sends a packet (not passive). It respects the --passive-only
    flag — callers are responsible for checking before calling.
    """
    try:
        arp_req = scapy.ARP(pdst=ip)
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        answered, _ = scapy.srp(  # type: ignore[attr-defined]
            broadcast / arp_req,
            iface=interface,
            timeout=timeout,
            verbose=False,
        )
        if answered:
            return str(answered[0][1].hwsrc).lower()
    except Exception:
        logger.debug("ARP probe for %s failed", ip, exc_info=True)
    return None
