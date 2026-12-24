"""ARP probe packet construction for find-device-ip.

Builds RFC 5227-style Address Conflict Detection (ACD) probes (ARP
"who-has" with psrc = 0.0.0.0) and fake-sender probes.
"""

from __future__ import annotations

from scapy.all import ARP, Ether

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ZERO_IP = "0.0.0.0"
OP_WHO_HAS = 1


def build_probe(iface_mac: str, target_ip: str, sender_ip: str = ZERO_IP) -> Ether:
    """Build an Ether/ARP "who-has" probe.

    Default sender_ip is 0.0.0.0, an RFC 5227-style Address Conflict
    Detection probe. Ether destination and ARP hwdst are broadcast;
    Ether src and ARP hwsrc are the interface MAC.
    """
    ether = Ether(src=iface_mac, dst=BROADCAST_MAC)
    arp = ARP(
        op=OP_WHO_HAS,
        psrc=sender_ip,
        hwsrc=iface_mac,
        pdst=target_ip,
        hwdst=BROADCAST_MAC,
    )
    return ether / arp
