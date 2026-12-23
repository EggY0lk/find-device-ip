"""ARP probe packet construction for network-discovery-cli.

Builds RFC 5227-style Address Conflict Detection (ACD) probes (ARP
"who-has" with psrc = 0.0.0.0) and fake-sender fallback probes.
"""

from __future__ import annotations

from scapy.all import ARP, Ether

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ZERO_IP = "0.0.0.0"
OP_WHO_HAS = 1
OP_IS_AT = 2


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


def _subnet_base(target_ip: str) -> str:
    """Return the first three octets of target_ip (assumes a /24 subnet)."""
    return ".".join(str(target_ip).split(".")[:3])


def build_probe_fallback(
    iface_mac: str, target_ip: str, sender_ip: str
) -> list[Ether]:
    """Build fallback probes with fake sender IPs .253 then .254.

    Used when a probe sent with ``sender_ip`` gets no reply: that sender
    is abandoned and two probes are built on the target's subnet with
    psrc ending in .253 and .254 respectively (common router addresses).
    Returns the Ether/ARP probes in fallback order. ``sender_ip`` is
    tried first when it is a real address; a 0.0.0.0 sender is skipped.
    """
    base = _subnet_base(target_ip)
    senders = [
        s for s in (sender_ip, f"{base}.253", f"{base}.254") if s and s != ZERO_IP
    ]
    seen: set[str] = set()
    probes: list[Ether] = []
    for sender in senders:
        if sender in seen:
            continue
        seen.add(sender)
        probes.append(build_probe(iface_mac, target_ip, sender_ip=sender))
    if not probes:
        probes.append(build_probe(iface_mac, target_ip, sender_ip=f"{base}.253"))
    return probes


def arp_reply_from(pkt) -> tuple[str, str] | None:
    """Extract (psrc, hwsrc) from an ARP reply (op == 2).

    Returns None when pkt is not an ARP reply.
    """
    if pkt.haslayer(ARP) and int(pkt[ARP].op) == OP_IS_AT:
        return str(pkt[ARP].psrc), str(pkt[ARP].hwsrc)
    return None
